package com.androidappmonitor.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.io.File
import java.util.zip.ZipFile
import androidx.work.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import java.time.LocalDate
import java.util.concurrent.TimeUnit

object Jobs {
    private const val HOURLY="monitor-hourly"
    private const val SCAN="monitor-scan"
    private const val UPLOAD="monitor-upload"
    private const val RECONCILE="monitor-reconcile"
    @Volatile var scanning=false
    @Volatile var uploading=false
    internal val scans=Mutex()
    internal val uploads=Mutex()
    fun start(c:Context){
        if(!SettingsStore(c).active()) return
        WorkManager.getInstance(c).enqueueUniquePeriodicWork(HOURLY,ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<ScanWorker>(1,TimeUnit.HOURS).build())
        WorkManager.getInstance(c).enqueueUniquePeriodicWork(RECONCILE,ExistingPeriodicWorkPolicy.KEEP,PeriodicWorkRequestBuilder<ReconcileWorker>(15,TimeUnit.MINUTES).build())
        if(Store.get(c).scanOverdue()) scan(c,catchUp=true)
        sync(c)
    }
    fun scan(c:Context,force:Boolean=false,catchUp:Boolean=false) {
        if(!SettingsStore(c).active()) return
        if(force)Store.get(c).requestForce()
        val r=OneTimeWorkRequestBuilder<ScanWorker>()
            .setInputData(workDataOf("catch_up" to catchUp)).build()
        WorkManager.getInstance(c).enqueueUniqueWork(SCAN,ExistingWorkPolicy.KEEP,r)
    }
    fun sync(c:Context) {
        val s=SettingsStore(c)
        if(!s.active() || !Vault(c).connected() || Store.get(c).authRequired() || Store.get(c).pendingCount()==0) return
        val r=OneTimeWorkRequestBuilder<UploadWorker>().setConstraints(Constraints.Builder()
            .setRequiredNetworkType(if(s.wifi) NetworkType.UNMETERED else NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL,30,TimeUnit.SECONDS).build()
        WorkManager.getInstance(c).enqueueUniqueWork(UPLOAD,ExistingWorkPolicy.KEEP,r)
    }
    fun networkAllowed(c:Context):Boolean {
        val cm=c.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps=cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && (!SettingsStore(c).wifi || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
    }
    fun networkChanged(c:Context){
        val s=SettingsStore(c)
        if(!s.active() || Store.get(c).pendingCount()==0 || Store.get(c).authRequired())return
        val r=OneTimeWorkRequestBuilder<UploadWorker>().setConstraints(Constraints.Builder().setRequiredNetworkType(if(s.wifi)NetworkType.UNMETERED else NetworkType.CONNECTED).build()).build()
        WorkManager.getInstance(c).enqueueUniqueWork(UPLOAD,ExistingWorkPolicy.REPLACE,r)
    }
    fun pause(c:Context){
        SettingsStore(c).enabled=false
        val w=WorkManager.getInstance(c)
        listOf(HOURLY,SCAN,UPLOAD,RECONCILE).forEach { w.cancelUniqueWork(it) }
    }
}

class ReconcileWorker(c:Context,p:WorkerParameters):CoroutineWorker(c,p){
    override suspend fun doWork():Result=withContext(Dispatchers.IO){
        val c=applicationContext
        if(SettingsStore(c).active()){
            val db=Store.get(c)
            db.recordReconcile()
            if(db.forceToken().isNotEmpty()) Jobs.scan(c)
            else if(Vault(c).connected() && db.scanOverdue()) Jobs.scan(c,catchUp=true)
            Jobs.sync(c)
        }
        Result.success()
    }
}

class ScanWorker(c:Context,p:WorkerParameters):CoroutineWorker(c,p) {
    override suspend fun doWork():Result=withContext(Dispatchers.IO) {
        Jobs.scans.withLock {
            val s=SettingsStore(applicationContext)
            if(!s.active() || !Vault(applicationContext).connected() || isStopped) return@withLock Result.success()
            val db=Store.get(applicationContext)
            if(inputData.getBoolean("catch_up",false) && db.forceToken().isEmpty() && !db.scanOverdue())
                return@withLock Result.success()
            val epoch=s.epoch()
            Jobs.scanning=true
            try {
                db.recordScanAttempt()
                val token=db.forceToken()
                val fresh=inventory(applicationContext)
                val pending=db.scan(fresh,false,nightDate(),s.includeSystem,s.includePermissions,token) { s.active() && !isStopped && s.epoch()==epoch && Vault(applicationContext).connected() }
                if(pending) Jobs.sync(applicationContext)
                Result.success()
            } catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){ db.error("Inventory or report preparation failed",true);Result.retry() }
            finally {Jobs.scanning=false}
        }
    }
}

class UploadWorker(c:Context,p:WorkerParameters):CoroutineWorker(c,p) {
    override suspend fun doWork():Result=withContext(Dispatchers.IO) {
        Jobs.uploads.withLock {
            val c=applicationContext;val s=SettingsStore(c);val db=Store.get(c)
            if(!s.active() || isStopped || db.authRequired()) return@withLock Result.success()
            if(!Jobs.networkAllowed(c)) return@withLock Result.retry()
            val epoch=s.epoch()
            Jobs.uploading=true
            try {
                db.recordUploadAttempt()
                val auth=Vault(c).read("auth") ?: return@withLock Result.success()
                val expected=OAuth.destinationBinding(auth.getString("account"),auth.getString("path"),auth.getString("root_id"))
                fun guard(){check(s.active() && !isStopped && s.epoch()==epoch && s.binding==expected && Vault(c).connected() && Jobs.networkAllowed(c)){"Monitoring paused or disconnected"}}
                guard()
                var generationFailed=false
                // Older healthy generations must drain even if new snapshot creation fails.
                try{db.materialize(s.includeSystem,s.includePermissions,{s.active() && !isStopped && s.epoch()==epoch})}
                catch(e:kotlinx.coroutines.CancellationException){throw e}catch(e:Exception){db.generationFailed();generationFailed=true}
                if(db.next()==null) return@withLock if(generationFailed)Result.retry()else Result.success()
                val client=DropboxHttp(OAuth.refresh(auth),::guard)
                val root=auth.getString("path")+"/"+deviceFolder(c)
                client.requireFolderId(auth.getString("path"),auth.getString("root_id"))
                client.requireFolderId(root,auth.getString("device_id"))
                client.folder(root+"/Archive");client.folder(root+"/Latest")
                while(true){
                    guard()
                    val p=db.next() ?: break
                    if(!ReportIntegrity.archivePath(p.archive))throw CorruptReport()
                    val report=ReportIntegrity.validate(p.file,p.id,p.digest)
                    if(!db.reportPolicy().allows(report.status))throw CorruptReport()
                    client.requireFolderId(auth.getString("path"),auth.getString("root_id"))
                    client.requireFolderId(root,auth.getString("device_id"))
                    client.folder(root+"/Archive/"+p.archive.substringBefore('/'))
                    val archiveHash=client.upload(root+"/Archive/"+p.archive,p.file,true)
                    if(archiveHash!=report.archiveHash)throw CorruptReport()
                    val names=ReportIntegrity.names
                    ZipFile(p.file).use { zip ->
                        val status=report.status
                        for(name in names) {
                            guard()
                            client.requireFolderId(auth.getString("path"),auth.getString("root_id"))
                            client.requireFolderId(root,auth.getString("device_id"))
                            val hash=client.uploadEntry(root+"/Latest/"+name,zip,name,db.expected(name),report.entryHashes.getValue(name))
                            db.rememberRemote(name,hash)
                        }
                        client.requireFolderId(auth.getString("path"),auth.getString("root_id"))
                        client.requireFolderId(root,auth.getString("device_id"))
                        val stamp=db.publication(p)
                        val marker=ReportIntegrity.committed(status,p.archive,stamp)
                        val markerHash=client.upload(root+"/Latest/Sync_Status.json",marker,false,db.expected("Sync_Status.json"))
                        db.rememberRemote("Sync_Status.json",markerHash)
                        for(name in names+"Sync_Status.json"){
                            guard()
                            client.verifyHash(root+"/Latest/"+name,requireNotNull(db.expected(name)))
                        }
                    }
                    client.requireFolderId(auth.getString("path"),auth.getString("root_id"))
                    client.requireFolderId(root,auth.getString("device_id"))
                    client.verifyHash(root+"/Archive/"+p.archive,report.archiveHash)
                    guard();db.complete(p)
                }
                if(generationFailed)Result.retry()else Result.success()
            } catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(e:CorruptReport){db.error("Local report missing, corrupt, or incompatible with report preferences. Pause and use Rebuild invalid report in Settings.");Result.failure()}
            catch(e:MissingReport){db.error("Local report payload missing. Pause and use Rebuild missing report in Settings.");Result.failure()}
            catch(e:ReportConflict){db.error("Dropbox report conflict: "+(e.message?:"remote report changed")+". Pause and use Verify or Restore existing reports in Settings.");Result.failure()}
            catch(e:DropboxFailure){
                if(e.status==409 && e.category in setOf("conflict","not_found","path_error")){db.error("Dropbox path or revision conflict. Pause and inspect the destination; pending data retained.");return@withLock Result.failure()}
                db.error(if(e.status==401 || e.status==400) "Dropbox authorization or configuration requires attention" else "Dropbox upload failed ("+e.status+")")
                if(e.status==401 || e.status==400 || e.status==403) {db.setAuthRequired(true);Result.failure()} else Result.retry()
            } catch(_:Exception){
                if(!s.active() || isStopped) Result.success() else {db.error("Upload pending; check network, destination conflict or storage limits");Result.retry()}
            } finally {Jobs.uploading=false}
        }
    }
}
