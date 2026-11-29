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
        sync(c)
    }
    fun scan(c:Context,force:Boolean=false) {
        if(!SettingsStore(c).active()) return
        if(force)Store.get(c).requestForce()
        val r=OneTimeWorkRequestBuilder<ScanWorker>().build()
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
            if(Store.get(c).forceToken().isNotEmpty())Jobs.scan(c)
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
            val epoch=s.epoch()
            Jobs.scanning=true
            try {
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
                val auth=Vault(c).read("auth") ?: return@withLock Result.success()
                val expected=OAuth.destinationBinding(auth.getString("account"),auth.getString("path"),auth.getString("root_id"))
                fun guard(){check(s.active() && !isStopped && s.epoch()==epoch && s.binding==expected && Vault(c).connected() && Jobs.networkAllowed(c)){"Monitoring paused or disconnected"}}
                guard()
                db.materialize(s.includeSystem,s.includePermissions,{s.active() && !isStopped && s.epoch()==epoch})
                if(db.next()==null) return@withLock Result.success()
                val client=DropboxHttp(OAuth.refresh(auth),::guard)
                val root=auth.getString("path")+"/"+deviceFolder(c)
                require(client.metadata(auth.getString("path")).getString("id")==auth.getString("root_id")) {"Dropbox root identity changed"}
                require(client.metadata(root).getString("id")==auth.getString("device_id")) {"Dropbox device folder identity changed"}
                client.folder(root+"/Archive");client.folder(root+"/Latest")
                while(true){
                    guard()
                    val p=db.next() ?: break
                    client.folder(root+"/Archive/"+p.archive.substringBefore('/'))
                    if(!p.file.isFile)throw MissingReport()
                    require(client.metadata(auth.getString("path")).getString("id")==auth.getString("root_id"))
                    require(client.metadata(root).getString("id")==auth.getString("device_id"))
                    client.upload(root+"/Archive/"+p.archive,p.file,true)
                    val names=listOf("Current_Apps.csv","New_Apps.csv","Removed_Apps.csv","Updated_Apps.csv","All_Changes.csv","Permissions.csv","Summary.txt")
                    ZipFile(p.file).use { zip ->
                        val status=JSONObject(zip.getInputStream(zip.getEntry("Sync_Status.json")).bufferedReader().use{it.readText()})
                        for(name in names) {
                            guard()
                            val tmp=File.createTempFile("report-",".part",c.cacheDir)
                            try {
                                zip.getInputStream(zip.getEntry(name)).use { input -> tmp.outputStream().use { input.copyTo(it) } }
                                val hash=client.upload(root+"/Latest/"+name,tmp,false,db.expected(name))
                                db.rememberRemote(name,hash)
                            } finally { tmp.delete() }
                        }
                        val stamp=db.publication(p)
                        status.put("state","committed").put("archive_path","Archive/"+p.archive).put("publication_started_at",stamp).put("publication_marker_at",stamp)
                        val marker=status.toString(2).toByteArray()
                        val markerHash=client.upload(root+"/Latest/Sync_Status.json",marker,false,db.expected("Sync_Status.json"))
                        db.rememberRemote("Sync_Status.json",markerHash)
                        for(name in names+"Sync_Status.json"){
                            guard()
                            require(client.metadata(root+"/Latest/"+name).optString("content_hash")==db.expected(name)) {"Published report verification failed"}
                        }
                    }
                    guard();db.complete(p)
                }
                Result.success()
            } catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(e:MissingReport){db.error("Local report payload missing. Pause and use Rebuild missing report in Settings.");Result.failure()}
            catch(e:ReportConflict){db.error("Dropbox report conflict. Pause and verify existing reports in Settings; restore a complete set if validation fails.");Result.failure()}
            catch(e:DropboxFailure){
                db.error(if(e.status==401 || e.status==400) "Dropbox authorization or configuration requires attention" else "Dropbox upload failed ("+e.status+")")
                if(e.status==401 || e.status==400 || e.status==403) {db.setAuthRequired(true);Result.failure()} else Result.retry()
            } catch(_:Exception){
                if(!s.active() || isStopped) Result.success() else {db.error("Upload pending; check network, destination conflict or storage limits");Result.retry()}
            } finally {Jobs.uploading=false}
        }
    }
}
