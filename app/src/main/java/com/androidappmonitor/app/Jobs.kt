package com.androidappmonitor.app

import android.content.Context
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
    internal val scans=Mutex()
    internal val uploads=Mutex()
    fun start(c:Context){
        if(!SettingsStore(c).active()) return
        WorkManager.getInstance(c).enqueueUniquePeriodicWork(HOURLY,ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<ScanWorker>(1,TimeUnit.HOURS).build())
        sync(c)
    }
    fun scan(c:Context,force:Boolean=false) {
        if(!SettingsStore(c).active()) return
        val r=OneTimeWorkRequestBuilder<ScanWorker>().setInputData(workDataOf("force" to force)).build()
        WorkManager.getInstance(c).enqueueUniqueWork(SCAN,ExistingWorkPolicy.APPEND_OR_REPLACE,r)
    }
    fun sync(c:Context) {
        val s=SettingsStore(c)
        if(!s.active() || !Vault(c).connected()) return
        val r=OneTimeWorkRequestBuilder<UploadWorker>().setConstraints(Constraints.Builder()
            .setRequiredNetworkType(if(s.wifi) NetworkType.UNMETERED else NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL,30,TimeUnit.SECONDS).build()
        WorkManager.getInstance(c).enqueueUniqueWork(UPLOAD,ExistingWorkPolicy.APPEND_OR_REPLACE,r)
    }
    fun pause(c:Context){
        SettingsStore(c).enabled=false
        val w=WorkManager.getInstance(c)
        listOf(HOURLY,SCAN,UPLOAD).forEach { w.cancelUniqueWork(it) }
    }
}

class ScanWorker(c:Context,p:WorkerParameters):CoroutineWorker(c,p) {
    override suspend fun doWork():Result=withContext(Dispatchers.IO) {
        Jobs.scans.withLock {
            val s=SettingsStore(applicationContext)
            if(!s.active() || !Vault(applicationContext).connected() || isStopped) return@withLock Result.success()
            val db=Store.get(applicationContext)
            try {
                val fresh=inventory(applicationContext)
                val pending=db.scan(fresh,inputData.getBoolean("force",false),nightDate(),s.includeSystem,s.includePermissions) { s.active() && !isStopped && Vault(applicationContext).connected() }
                if(pending) Jobs.sync(applicationContext)
                Result.success()
            } catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){ db.error("Inventory or report preparation failed",true);Result.retry() }
        }
    }
}

class UploadWorker(c:Context,p:WorkerParameters):CoroutineWorker(c,p) {
    override suspend fun doWork():Result=withContext(Dispatchers.IO) {
        Jobs.uploads.withLock {
            val c=applicationContext;val s=SettingsStore(c);val db=Store.get(c)
            if(!s.active() || isStopped) return@withLock Result.success()
            try {
                val auth=Vault(c).read("auth") ?: return@withLock Result.success()
                val expected=sha256((auth.getString("account")+"\n"+auth.getString("path").lowercase(java.util.Locale.ROOT)).toByteArray())
                fun guard(){check(s.active() && !isStopped && s.binding==expected && Vault(c).connected()){"Monitoring paused or disconnected"}}
                guard()
                if(db.next()==null) return@withLock Result.success()
                val client=DropboxHttp(OAuth.refresh(auth),::guard)
                val root=auth.getString("path")+"/"+deviceFolder(c)
                client.folder(root);client.folder(root+"/Archive");client.folder(root+"/Latest")
                while(true){
                    guard()
                    val p=db.next() ?: break
                    client.folder(root+"/Archive/"+p.archive.substringBefore('/'))
                    client.upload(root+"/Archive/"+p.archive,p.bytes,true)
                    val files=Reports.unzip(p.bytes)
                    val status=JSONObject(String(files.getValue("Sync_Status.json"),Charsets.UTF_8))
                    for((name,bytes) in files) if(name!="Sync_Status.json") client.upload(root+"/Latest/"+name,bytes,false)
                    // Latest is only committed when the marker has been verified. The archive remains a frozen scan snapshot.
                    status.put("state","committed").put("archive_path","Archive/"+p.archive).put("last_successful_upload",nowIso())
                    client.upload(root+"/Latest/Sync_Status.json",status.toString(2).toByteArray(),false)
                    guard();db.complete(p)
                }
                Result.success()
            } catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(e:DropboxFailure){
                db.error(if(e.status==401 || e.status==400) "Dropbox authorization or configuration requires attention" else "Dropbox upload failed ("+e.status+")")
                if(e.status==401 || e.status==400 || e.status==403) Result.failure() else Result.retry()
            } catch(_:Exception){
                if(!s.active() || isStopped) Result.success() else {db.error("Upload pending; retrying (network, destination, or storage error)");Result.retry()}
            }
        }
    }
}
