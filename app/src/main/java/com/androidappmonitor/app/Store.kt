package com.androidappmonitor.app

import android.content.Context
import android.content.ContentValues
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONObject
import org.json.JSONArray
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.io.File
import java.io.FileOutputStream
import java.io.ByteArrayOutputStream
import java.io.ByteArrayInputStream
import java.util.zip.ZipOutputStream
import java.util.zip.ZipInputStream
import java.util.zip.ZipEntry

data class Pending(val seq: Long, val id: String, val archive: String, val file: File, val publication: String, val digest:String)
data class ViewState(val apps: List<JSONObject>, val events: List<JSONObject>, val pending: Int,
    val scan: String, val upload: String, val error: String, val baseline: Boolean, val reportScan: String = "")
object Csv {
    fun cell(value: Any?): String {
        var s = if (value == null || value == JSONObject.NULL) "unknown" else value.toString()
        if (s.trimStart().firstOrNull() in listOf('=', '+', '-', '@') || s.startsWith("\t") || s.startsWith("\r") || s.startsWith("\n")) s = "'" + s
        return "\"" + s.replace("\"","\"\"") + "\""
    }
    fun table(columns: List<String>, rows: List<List<Any?>>): ByteArray =
        (listOf(columns) + rows).joinToString("\r\n", postfix="\r\n") { row -> row.joinToString(",") { cell(it) } }.toByteArray(Charsets.UTF_8)
}
object Reports {
    val columns = listOf("label","package","version_name","version_code","first_install_ms","last_update_ms","first_observed","last_observed","installer","source","system","enabled","target_sdk","launcher")
    val eventColumns = listOf("event_id","observed_at","kind","package","label","before","after")
    fun generate(apps: List<JSONObject>, events: List<JSONObject>, id: String, epoch: String, scanned: String, previousUpload: String, count: Int): Map<String,ByteArray> {
        val result = linkedMapOf<String,ByteArray>()
        result["Current_Apps.csv"] = Csv.table(columns, apps.map { a -> columns.map { k -> if (k=="source") sourceLabel(a.optString("installer")) else a.opt(k) } })
        fun eventReport(kinds: Set<String>?): ByteArray = Csv.table(eventColumns, events.filter { kinds == null || it.optString("kind") in kinds }.map { e -> eventColumns.map { e.opt(it) } })
        result["New_Apps.csv"] = eventReport(setOf("installed","reinstalled"))
        result["Removed_Apps.csv"] = eventReport(setOf("removed"))
        result["Updated_Apps.csv"] = eventReport(setOf("updated"))
        result["All_Changes.csv"] = eventReport(null)
        val perms = mutableListOf<List<Any?>>()
        for (a in apps) {
            val p = a.optJSONObject("permissions") ?: continue
            for (name in p.keys().asSequence().sorted()) perms += listOf(a.optString("package"),name,p.opt(name))
        }
        result["Permissions.csv"] = Csv.table(listOf("package","requested_permission","granted"),perms)
        val recent = events.takeLast(20).asReversed().joinToString("\n") { e -> listOf("observed_at","kind","label","package").joinToString(" | ") { e.optString(it).replace('\n',' ').replace('\r',' ') } }
        result["Summary.txt"] = ("Android App Monitor\nGeneration: "+id+"\nHistory epoch: "+epoch+"\nScanned UTC: "+scanned+
            "\nTotal: "+apps.size+"\nSystem: "+apps.count { it.optBoolean("system") }+
            "\nUser: "+apps.count { !it.optBoolean("system") }+"\nRecent changes:\n"+recent+"\n").toByteArray()
        val checksums = JSONObject()
        result.forEach { (k,v) -> checksums.put(k,sha256(v)) }
        result["Sync_Status.json"] = JSONObject().put("schema",1).put("build",BuildConfig.VERSION_NAME)
            .put("generation_id",id).put("history_epoch",epoch).put("last_successful_scan",scanned)
            .put("previous_successful_upload",previousUpload).put("monitoring","enabled_at_scan")
            .put("pending_generations_at_scan",count).put("schedule","hourly; health report every 6h when queue is empty; nightly phone-local midnight")
            .put("state","snapshot").put("sha256",checksums).toString(2).toByteArray()
        return result
    }
    fun zip(files: Map<String,ByteArray>): ByteArray {
        val b = ByteArrayOutputStream()
        ZipOutputStream(b).use { z -> files.forEach { (name,bytes) -> z.putNextEntry(ZipEntry(name)); z.write(bytes); z.closeEntry() } }
        return b.toByteArray()
    }
    fun unzip(bytes: ByteArray): Map<String,ByteArray> {
        val result = linkedMapOf<String,ByteArray>()
        ZipInputStream(ByteArrayInputStream(bytes)).use { z ->
            while (true) { val e = z.nextEntry ?: break; result[e.name] = z.readBytes(); z.closeEntry() }
        }
        return result
    }
}

class Store internal constructor(c: Context, dbName:String="monitor.db", private val beforeGenerate:()->Unit={}): SQLiteOpenHelper(c.applicationContext,dbName,null,4) {
    private val appContext=c.applicationContext
    private val spool = File(c.noBackupFilesDir,if(dbName=="monitor.db")"report-spool" else "report-spool-"+dbName).apply { mkdirs() }
    private val legacyPrefs=c.getSharedPreferences("settings",Context.MODE_PRIVATE)
    private fun payload(id:String)=File(spool,id+".zip")
    companion object {
        @Volatile private var instance: Store? = null
        fun get(c: Context): Store = instance ?: synchronized(this) { instance ?: Store(c).also { instance=it } }
    }
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT NOT NULL)")
        db.execSQL("CREATE TABLE apps(pkg TEXT PRIMARY KEY,data TEXT NOT NULL)")
        db.execSQL("CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,data TEXT NOT NULL)")
        db.execSQL("CREATE TABLE removed(pkg TEXT PRIMARY KEY)")
        db.execSQL("CREATE TABLE queue(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,path TEXT NOT NULL,publication TEXT NOT NULL)")
        db.execSQL("CREATE TABLE scan_runs(seq INTEGER PRIMARY KEY AUTOINCREMENT,observed TEXT NOT NULL,result TEXT NOT NULL)")
        db.execSQL("CREATE TABLE sync_history(seq INTEGER PRIMARY KEY AUTOINCREMENT,generation TEXT NOT NULL,completed TEXT NOT NULL)")
        db.execSQL("CREATE TABLE nights(day TEXT PRIMARY KEY)")
        db.execSQL("CREATE TABLE remote_files(name TEXT PRIMARY KEY, hash TEXT NOT NULL)")
        db.execSQL("CREATE TABLE known_apps(pkg TEXT PRIMARY KEY,data TEXT NOT NULL)")
        createV4(db)
        put(db,"epoch",UUID.randomUUID().toString())
    }
    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        require(oldVersion in 1..3 && newVersion==4) {"Missing database migration"}
        if(oldVersion==1){
        db.execSQL("ALTER TABLE queue RENAME TO queue_v1")
        db.execSQL("CREATE TABLE queue(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,path TEXT NOT NULL,publication TEXT NOT NULL)")
        db.rawQuery("SELECT seq,id,path,payload FROM queue_v1",null).use { cur ->
            while(cur.moveToNext()){
                val id=cur.getString(1)
                writePayload(id,cur.getBlob(3))
                db.insertOrThrow("queue",null,ContentValues().apply { put("seq",cur.getLong(0));put("id",id);put("path",cur.getString(2));put("publication","") })
            }
        }
        db.execSQL("DROP TABLE queue_v1")
        db.execSQL("CREATE TABLE nights(day TEXT PRIMARY KEY)")
        db.execSQL("CREATE TABLE remote_files(name TEXT PRIMARY KEY, hash TEXT NOT NULL)")
        val day=meta(db,"night")
        if(day.isNotBlank()) db.insertOrThrow("nights",null,ContentValues().apply { put("day",day) })
        }
        if(oldVersion<3){
            db.execSQL("CREATE TABLE known_apps(pkg TEXT PRIMARY KEY,data TEXT NOT NULL)")
            db.execSQL("INSERT INTO known_apps SELECT pkg,data FROM apps")
        }
        createV4(db)
        val latest=db.rawQuery("SELECT MAX(day) FROM nights",null).use{it.moveToFirst();it.getString(0).orEmpty()}
        put(db,"night_highwater",latest)
    }
    private fun createV4(db:SQLiteDatabase){
        db.execSQL("CREATE TABLE nightly_gaps(first_day TEXT NOT NULL,last_day TEXT NOT NULL,recorded_at TEXT NOT NULL,PRIMARY KEY(first_day,last_day))")
        db.execSQL("ALTER TABLE queue ADD COLUMN digest TEXT NOT NULL DEFAULT ''")
        put(db,"report_system",legacyPrefs.getBoolean("system",true).toString())
        put(db,"report_permissions",legacyPrefs.getBoolean("permissions",true).toString())
    }
    private fun writePayload(id:String,bytes:ByteArray) {
        val tmp=File(spool,id+".tmp")
        FileOutputStream(tmp).use { it.write(bytes);it.fd.sync() }
        check(tmp.renameTo(payload(id))) {"Could not finalize report"}
    }
    private fun writeGeneration(db:SQLiteDatabase,id:String,at:String,includeSystem:Boolean,includePermissions:Boolean) {
        beforeGenerate()
        val tmp=File(spool,id+".tmp")
        val checksums=JSONObject()
        val summaryRecent=java.util.ArrayDeque<String>()
        var total=0;var systems=0
        fun read(sql:String,action:(JSONObject)->Unit){
            db.rawQuery(sql,null).use { c -> while(c.moveToNext())action(JSONObject(c.getString(0))) }
        }
        fun appAllowed(a:JSONObject)=includeSystem || !a.optBoolean("system")
        fun eventAllowed(e:JSONObject)=includeSystem || !(e.optJSONObject("after")?:e.optJSONObject("before"))?.optBoolean("system",false).let{it==true}
        FileOutputStream(tmp).use { raw ->
            ZipOutputStream(raw).use { zip ->
                fun entry(name:String,includeHash:Boolean=true,action:((ByteArray)->Unit)->Unit){
                    zip.putNextEntry(ZipEntry(name))
                    val md=java.security.MessageDigest.getInstance("SHA-256")
                    action { bytes -> zip.write(bytes);md.update(bytes) }
                    zip.closeEntry()
                    if(includeHash)checksums.put(name,md.digest().joinToString(""){"%02x".format(it.toInt() and 255)})
                }
                fun row(values:List<Any?>,write:(ByteArray)->Unit){
                    write((values.joinToString(","){Csv.cell(it)}+"\r\n").toByteArray(Charsets.UTF_8))
                }
                entry("Current_Apps.csv"){ write ->
                    row(Reports.columns,write)
                    read("SELECT data FROM apps ORDER BY pkg"){a ->
                        if(appAllowed(a)){
                            total++;if(a.optBoolean("system"))systems++
                            row(Reports.columns.map{k->if(k=="source")sourceLabel(a.optString("installer"))else a.opt(k)},write)
                        }
                    }
                }
                val kinds=linkedMapOf("New_Apps.csv" to setOf("installed","reinstalled"),"Removed_Apps.csv" to setOf("removed"),"Updated_Apps.csv" to setOf("updated"),"All_Changes.csv" to emptySet())
                for((name,accepted) in kinds)entry(name){write ->
                    row(Reports.eventColumns,write)
                    read("SELECT data FROM events ORDER BY seq"){e->
                        if(eventAllowed(e) && (accepted.isEmpty() || e.optString("kind") in accepted)){
                            if(!includePermissions){e.optJSONObject("before")?.remove("permissions");e.optJSONObject("after")?.remove("permissions")}
                            row(Reports.eventColumns.map{e.opt(it)},write)
                            if(name=="All_Changes.csv"){
                                if(summaryRecent.size==20)summaryRecent.removeFirst()
                                val a=e.optJSONObject("after")?:e.optJSONObject("before")
                                summaryRecent.addLast(listOf(e.optString("observed_at"),e.optString("kind"),e.optString("label"),sourceLabel(a?.optString("installer").orEmpty())).joinToString(" | ").replace('\n',' ').replace('\r',' '))
                            }
                        }
                    }
                }
                entry("Permissions.csv"){write->
                    row(listOf("package","requested_permission","granted"),write)
                    if(includePermissions)read("SELECT data FROM apps ORDER BY pkg"){a->
                        if(appAllowed(a))a.optJSONObject("permissions")?.let{p->
                            for(name in p.keys().asSequence().sorted())row(listOf(a.optString("package"),name,p.opt(name)),write)
                        }
                    }
                }
                entry("Summary.txt"){write->
                    val summary="Android App Monitor\nGeneration: "+id+"\nHistory epoch: "+meta(db,"epoch")+"\nScanned UTC: "+at+
                        "\nTotal: "+total+"\nSystem: "+systems+"\nUser: "+(total-systems)+"\nPrevious verified upload: "+meta(db,"upload")+
                        "\nRecent changes:\n"+summaryRecent.toList().asReversed().joinToString("\n")+"\n"
                    write(summary.toByteArray(Charsets.UTF_8))
                }
                entry("Sync_Status.json",false){write->
                    write(JSONObject().put("schema",1).put("build",BuildConfig.VERSION_NAME).put("generation_id",id)
                        .put("history_epoch",meta(db,"epoch")).put("last_successful_scan",at)
                        .put("previous_successful_upload",meta(db,"upload")).put("last_error_at_scan",meta(db,"error"))
                        .put("monitoring","enabled_at_scan").put("pending_generations_at_scan",count(db)+1)
                        .put("schedule","hourly; health report every 6h when queue is empty; nightly phone-local midnight").put("state","snapshot").put("sha256",checksums)
                        .put("include_system",includeSystem).put("include_permissions",includePermissions)
                        .put("nightly_gaps",nightlyGaps(db)).put("night_requested",meta(db,"night_requested"))
                        .put("health",health(db,at))
                        .toString(2).toByteArray(Charsets.UTF_8))
                }
                zip.finish();zip.flush();raw.fd.sync()
            }
        }
        check(tmp.renameTo(payload(id))) {"Could not finalize report"}
    }
    private fun cleanOrphans(db:SQLiteDatabase) {
        val ids=db.rawQuery("SELECT id FROM queue",null).use { cur -> buildSet { while(cur.moveToNext()) add(cur.getString(0)) } }
        spool.listFiles()?.filter { it.isFile && (it.name.endsWith(".tmp") || it.name.endsWith(".zip") && it.name.removeSuffix(".zip") !in ids) }?.forEach { it.delete() }
    }
    @Synchronized fun expected(name:String):String? = readableDatabase.rawQuery("SELECT hash FROM remote_files WHERE name=?",arrayOf(name)).use { if(it.moveToFirst())it.getString(0) else null }
    @Synchronized fun rememberRemote(name:String,hash:String) {
        check(writableDatabase.insertWithOnConflict("remote_files",null,ContentValues().apply { put("name",name);put("hash",hash) },SQLiteDatabase.CONFLICT_REPLACE)!=-1L)
    }
    @Synchronized fun publication(p:Pending):String {
        if(p.publication.isNotBlank())return p.publication
        val at=nowIso()
        check(writableDatabase.update("queue",ContentValues().apply { put("publication",at) },"id=?",arrayOf(p.id))==1)
        return at
    }
    @Synchronized fun fullView():ViewState = readView(false)
    private fun nightlyGaps(db:SQLiteDatabase):JSONArray=JSONArray().apply{
        db.rawQuery("SELECT first_day,last_day,recorded_at FROM nightly_gaps ORDER BY first_day",null).use{cur->while(cur.moveToNext())put(JSONObject().put("first_day",cur.getString(0)).put("last_day",cur.getString(1)).put("recorded_at",cur.getString(2)))}
    }
    @Synchronized fun reportPolicy():ReportPolicy {val db=readableDatabase;return ReportPolicy(meta(db,"report_system")!="false",meta(db,"report_permissions")!="false")}
    @Synchronized fun changePolicy(policy:ReportPolicy){
        val db=writableDatabase;db.beginTransaction()
        try{
            if(reportPolicy()==policy)return
            // Explicitly confirmed supersession; no remote archive or local observations are removed.
            val n=count(db)
            db.delete("queue",null,null)
            put(db,"report_system",policy.system.toString());put(db,"report_permissions",policy.permissions.toString())
            if(meta(db,"baseline")=="yes")put(db,"generation_requested","yes")
            else put(db,"force_token",UUID.randomUUID().toString())
            db.insertOrThrow("scan_runs",null,ContentValues().apply{put("observed",nowIso());put("result","Owner changed report inclusion; superseded "+n+" queued snapshots; history retained")})
            db.setTransactionSuccessful()
        }finally{db.endTransaction()}
        cleanOrphans(db)
    }
    @Synchronized fun recordScanAttempt(){put(writableDatabase,"scan_attempt",nowIso())}
    @Synchronized fun recordReconcile(){put(writableDatabase,"reconcile_attempt",nowIso())}
    @Synchronized fun recordUploadAttempt(){put(writableDatabase,"upload_attempt",nowIso())}
    @Synchronized fun scanOverdue():Boolean =
        Reliability.due(meta(readableDatabase,"scan"),Instant.now(),Reliability.OVERDUE_SECONDS)

    private fun health(db:SQLiteDatabase,at:String):JSONObject {
        val captured=Instant.now()
        val cutoff=captured.minusSeconds(86400).toString()
        var successes=0
        var failures=0
        val successTimes=mutableListOf<Instant>()
        db.rawQuery("SELECT observed,result FROM scan_runs WHERE julianday(observed)>=julianday(?) AND julianday(observed)<=julianday(?) ORDER BY seq",arrayOf(cutoff,captured.toString())).use { cur ->
            while(cur.moveToNext()){
                val result=cur.getString(1)
                if(result=="success"){
                    successes++
                    runCatching{Instant.parse(cur.getString(0))}.getOrNull()?.let{successTimes.add(it)}
                } else if(result=="Inventory or report preparation failed") failures++
            }
        }
        val recent=JSONArray()
        db.rawQuery("SELECT observed,result FROM scan_runs ORDER BY seq DESC LIMIT 48",null).use { cur ->
            while(cur.moveToNext())recent.put(JSONObject().put("observed_at",cur.getString(0)).put("result",cur.getString(1)))
        }
        return JSONObject().put("captured_at",captured.toString())
            .put("last_scan_attempt",meta(db,"scan_attempt")).put("last_reconcile",meta(db,"reconcile_attempt"))
            .put("last_upload_attempt",meta(db,"upload_attempt")).put("scan_successes_24h",successes)
            .put("scan_failures_24h",failures).put("recent_scan_outcomes",recent)
            .put("largest_observed_scan_gap_seconds_24h",Reliability.largestGapSeconds(successTimes) ?: JSONObject.NULL)
            .put("next_scan_target",Reliability.next(at,Reliability.SCAN_SECONDS))
            .put("next_heartbeat_target",Reliability.next(at,Reliability.HEARTBEAT_SECONDS))
            .put("battery_optimization_exempt",BackgroundHealth.batteryExempt(appContext) ?: JSONObject.NULL)
            .put("background_restricted",BackgroundHealth.restricted(appContext) ?: JSONObject.NULL)
    }

    @Synchronized fun pendingCount():Int {val db=readableDatabase;return count(db)+if(meta(db,"generation_requested")=="yes")1 else 0}
    @Synchronized fun requestForce(){put(writableDatabase,"force_token",UUID.randomUUID().toString())}
    @Synchronized fun forceToken():String=meta(readableDatabase,"force_token")
    @Synchronized fun pinnedDevice():String=meta(readableDatabase,"device_folder_id")
    @Synchronized fun pinDevice(id:String){val db=writableDatabase;require(meta(db,"device_folder_id").let{it.isEmpty()||it==id}){"Device folder identity changed"};put(db,"device_folder_id",id)}
    @Synchronized fun adopt(hashes:Map<String,String>){val db=writableDatabase;db.beginTransaction();try{for((name,hash) in hashes) rememberRemote(name,hash);put(db,"error","");db.setTransactionSuccessful()}finally{db.endTransaction()}}
    @Synchronized fun exportReports(file:File){val db=readableDatabase;val id=UUID.randomUUID().toString();try{writeGeneration(db,id,meta(db,"scan"),true,true);payload(id).copyTo(file,overwrite=true)}finally{payload(id).delete();File(spool,id+".tmp").delete()}}
    @Synchronized fun setAuthRequired(value:Boolean){put(writableDatabase,"auth_required",if(value)"yes" else "")}
    @Synchronized fun authRequired():Boolean=meta(readableDatabase,"auth_required")=="yes"
    @Synchronized fun setWork(kind:String,value:Boolean){put(writableDatabase,kind,if(value)"yes" else "")}
    @Synchronized fun work(kind:String):Boolean=meta(readableDatabase,kind)=="yes"

    private fun put(db: SQLiteDatabase,k: String,v: String) {
        check(db.insertWithOnConflict("meta",null,ContentValues().apply { put("k",k);put("v",v) },SQLiteDatabase.CONFLICT_REPLACE)!=-1L)
    }
    private fun meta(db: SQLiteDatabase,k: String): String = db.rawQuery("SELECT v FROM meta WHERE k=?",arrayOf(k)).use { if(it.moveToFirst()) it.getString(0) else "" }
    private fun rows(db: SQLiteDatabase,sql: String): List<JSONObject> = db.rawQuery(sql,null).use { cur -> buildList { while(cur.moveToNext()) add(JSONObject(cur.getString(0))) } }
    private fun count(db: SQLiteDatabase): Int = db.rawQuery("SELECT COUNT(*) FROM queue",null).use { it.moveToFirst();it.getInt(0) }
    @Synchronized fun view(): ViewState = readView(true)
    private fun readView(limited:Boolean):ViewState {
        val db=readableDatabase
        return ViewState(rows(db,"SELECT data FROM apps ORDER BY pkg"),rows(db,if(limited)"SELECT data FROM (SELECT seq,data FROM events ORDER BY seq DESC LIMIT 500) ORDER BY seq" else "SELECT data FROM events ORDER BY seq"),count(db)+if(meta(db,"generation_requested")=="yes")1 else 0,meta(db,"scan"),meta(db,"upload"),listOf(meta(db,"scan_error"),meta(db,"generation_error"),meta(db,"error")).filter{it.isNotBlank()}.joinToString(" • "),meta(db,"baseline")=="yes",meta(db,"last_report_scan"))
    }
    @Synchronized fun scan(fresh: Map<String,JSONObject>, force: Boolean, nightly: String, includeSystem: Boolean, includePermissions: Boolean, forceToken:String, allowed: ()->Boolean): Boolean {
        val db=writableDatabase
        db.beginTransaction()
        try {
            if (!allowed()) return false
            val at=nowIso()
            val old=rows(db,"SELECT data FROM apps").associateBy { it.getString("package") }
            val removed=db.rawQuery("SELECT pkg FROM removed",null).use { cur -> buildSet { while(cur.moveToNext()) add(cur.getString(0)) } }
            val hadBaseline=meta(db,"baseline")=="yes"
            val known=rows(db,"SELECT data FROM known_apps").associateBy{it.getString("package")}
            val changes=Diff.changes(old.mapValues{(pkg,value)->known[pkg]?:value},fresh,hadBaseline,removed)
            val nightDue=db.rawQuery("SELECT 1 FROM nights WHERE day=?",arrayOf(nightly)).use { !it.moveToFirst() }
            val high=meta(db,"night_highwater")
            val previousPending=meta(db,"night_requested")
            if(high.isEmpty() || nightly>high){
                for(gap in NightlyGaps.between(high,nightly,previousPending==high && high.isNotEmpty())){
                    db.execSQL("INSERT OR IGNORE INTO nightly_gaps(first_day,last_day,recorded_at) VALUES(?,?,?)",arrayOf(gap.first,gap.last,at))
                }
                put(db,"night_highwater",nightly)
            }
            for ((pkg,a) in fresh) {
                val prior=old[pkg]
                a.put("first_observed",if(prior!=null && prior.optLong("first_install_ms")==a.optLong("first_install_ms")) prior.optString("first_observed",at) else at)
                a.put("last_observed",at)
                check(db.insertWithOnConflict("apps",null,ContentValues().apply { put("pkg",pkg);put("data",a.toString()) },SQLiteDatabase.CONFLICT_REPLACE)!=-1L)
                val comparison=Diff.lastKnown(known[pkg],a)
                check(db.insertWithOnConflict("known_apps",null,ContentValues().apply{put("pkg",pkg);put("data",comparison.toString())},SQLiteDatabase.CONFLICT_REPLACE)!=-1L)
            }
            for (change in changes) {
                val e=JSONObject().put("event_id",UUID.randomUUID().toString()).put("observed_at",at)
                    .put("kind",change.kind).put("package",change.pkg).put("label",(change.after?:change.before)?.optString("label")?:change.pkg)
                    .put("before",change.before?:JSONObject.NULL).put("after",change.after?:JSONObject.NULL)
                db.insertOrThrow("events",null,ContentValues().apply { put("data",e.toString()) })
                if(change.kind=="removed") {
                    db.delete("apps","pkg=?",arrayOf(change.pkg))
                    db.delete("known_apps","pkg=?",arrayOf(change.pkg))
                    db.insertWithOnConflict("removed",null,ContentValues().apply { put("pkg",change.pkg) },SQLiteDatabase.CONFLICT_IGNORE)
                }
            }
            put(db,"baseline","yes");put(db,"scan",at);put(db,"scan_error","")
            db.insertOrThrow("scan_runs",null,ContentValues().apply { put("observed",at);put("result","success") })
            val heartbeat=Reliability.heartbeatDue(meta(db,"last_report_scan"),Instant.parse(at),pendingCount())
            val dirty = !hadBaseline || changes.isNotEmpty() || nightDue || force || forceToken.isNotEmpty() || heartbeat
            if(dirty) put(db,"generation_requested","yes")
            if(nightDue && (previousPending.isBlank() || nightly>=previousPending)) put(db,"night_requested",nightly)
            if(forceToken.isNotEmpty() && meta(db,"force_token")==forceToken)put(db,"force_token","")
            if (!allowed()) return false
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
        // Observation is now durable even when the report spool cannot be written.
        try{materialize(includeSystem,includePermissions,allowed)}catch(e:Exception){generationFailed(); /* observations already committed */}
        return pendingCount()>0
    }
    @Synchronized fun materialize(includeSystem:Boolean,includePermissions:Boolean,allowed:()->Boolean){
        val db=writableDatabase
        if(!allowed() || meta(db,"generation_requested")!="yes")return
        check(reportPolicy()==ReportPolicy(includeSystem,includePermissions)){"Report policy changed"}
        cleanOrphans(db)
        db.beginTransaction()
        try{
            val id=UUID.randomUUID().toString()
            val at=meta(db,"scan")
            val stamp=DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss-SSS").withZone(ZoneOffset.UTC).format(Instant.now())
            val path=stamp.take(10)+"/"+stamp+"_"+id.take(8)+".zip"
            writeGeneration(db,id,at,includeSystem,includePermissions)
            val digest=ReportIntegrity.validate(payload(id),id).archiveHash
            if(!allowed())return
            db.insertOrThrow("queue",null,ContentValues().apply{put("id",id);put("path",path);put("publication","");put("digest",digest)})
            val night=meta(db,"night_requested")
            if(night.isNotBlank())db.insertWithOnConflict("nights",null,ContentValues().apply{put("day",night)},SQLiteDatabase.CONFLICT_IGNORE)
            put(db,"last_report_scan",at)
            put(db,"night_requested","");put(db,"generation_requested","");put(db,"generation_error","")
            db.setTransactionSuccessful()
        }finally{db.endTransaction()}
    }
    @Synchronized fun generationFailed(){put(writableDatabase,"generation_error","New report preparation failed; observations retained; existing reports can still upload")}
    @Synchronized fun rebuildMissingHead():Boolean{
        val p=next()?:return false
        if(runCatching{ReportIntegrity.archivePath(p.archive) && reportPolicy().allows(ReportIntegrity.validate(p.file,p.id,p.digest).status)}.getOrDefault(false))return false
        val db=writableDatabase
        db.beginTransaction()
        try{
            put(db,"generation_requested","yes")
            db.insertOrThrow("scan_runs",null,ContentValues().apply{put("observed",nowIso());put("result","Missing or corrupt payload superseded; history retained")})
            check(db.delete("queue","id=?",arrayOf(p.id))==1)
            db.setTransactionSuccessful()
        }finally{db.endTransaction()}
        return true
    }
    @Synchronized fun next(): Pending? = readableDatabase.rawQuery("SELECT seq,id,path,publication,digest FROM queue ORDER BY seq LIMIT 1",null).use { if(it.moveToFirst()) Pending(it.getLong(0),it.getString(1),it.getString(2),payload(it.getString(1)),it.getString(3),it.getString(4)) else null }
    @Synchronized fun complete(p: Pending) {
        val db=writableDatabase
        db.beginTransaction()
        try {
            val time=nowIso()
            if(db.delete("queue","seq=? AND id=?",arrayOf(p.seq.toString(),p.id))==1) {
                put(db,"upload",time);put(db,"error","")
                db.insertOrThrow("sync_history",null,ContentValues().apply { put("generation",p.id);put("completed",time) })
            }
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
        cleanOrphans(db)
    }
    @Synchronized fun error(code: String, scan: Boolean=false) {
        val db=writableDatabase;put(db,if(scan)"scan_error" else "error",code)
        if(scan) db.insertOrThrow("scan_runs",null,ContentValues().apply { put("observed",nowIso());put("result",code) })
    }
    @Synchronized fun clearHistory() {
        val db=writableDatabase
        db.beginTransaction()
        try {
            require(pendingCount()==0) { "Pending uploads must be resolved first" }
            db.delete("events",null,null);db.delete("removed",null,null)
            put(db,"epoch",UUID.randomUUID().toString())
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }
}
