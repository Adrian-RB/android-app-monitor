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
import java.io.ByteArrayOutputStream
import java.io.ByteArrayInputStream
import java.util.zip.ZipOutputStream
import java.util.zip.ZipInputStream
import java.util.zip.ZipEntry

data class Pending(val seq: Long, val id: String, val archive: String, val bytes: ByteArray)
data class ViewState(val apps: List<JSONObject>, val events: List<JSONObject>, val pending: Int,
    val scan: String, val upload: String, val error: String, val baseline: Boolean)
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
            .put("pending_generations_at_scan",count).put("schedule","hourly; nightly phone-local midnight")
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

class Store private constructor(c: Context): SQLiteOpenHelper(c.applicationContext,"monitor.db",null,1) {
    companion object {
        @Volatile private var instance: Store? = null
        fun get(c: Context): Store = instance ?: synchronized(this) { instance ?: Store(c).also { instance=it } }
    }
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT NOT NULL)")
        db.execSQL("CREATE TABLE apps(pkg TEXT PRIMARY KEY,data TEXT NOT NULL)")
        db.execSQL("CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,data TEXT NOT NULL)")
        db.execSQL("CREATE TABLE removed(pkg TEXT PRIMARY KEY)")
        db.execSQL("CREATE TABLE queue(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,path TEXT NOT NULL,payload BLOB NOT NULL)")
        db.execSQL("CREATE TABLE scan_runs(seq INTEGER PRIMARY KEY AUTOINCREMENT,observed TEXT NOT NULL,result TEXT NOT NULL)")
        db.execSQL("CREATE TABLE sync_history(seq INTEGER PRIMARY KEY AUTOINCREMENT,generation TEXT NOT NULL,completed TEXT NOT NULL)")
        put(db,"epoch",UUID.randomUUID().toString())
    }
    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) { error("Missing database migration") }
    private fun put(db: SQLiteDatabase,k: String,v: String) {
        db.insertWithOnConflict("meta",null,ContentValues().apply { put("k",k);put("v",v) },SQLiteDatabase.CONFLICT_REPLACE)
    }
    private fun meta(db: SQLiteDatabase,k: String): String = db.rawQuery("SELECT v FROM meta WHERE k=?",arrayOf(k)).use { if(it.moveToFirst()) it.getString(0) else "" }
    private fun rows(db: SQLiteDatabase,sql: String): List<JSONObject> = db.rawQuery(sql,null).use { cur -> buildList { while(cur.moveToNext()) add(JSONObject(cur.getString(0))) } }
    private fun count(db: SQLiteDatabase): Int = db.rawQuery("SELECT COUNT(*) FROM queue",null).use { it.moveToFirst();it.getInt(0) }
    @Synchronized fun view(): ViewState {
        val db=readableDatabase
        return ViewState(rows(db,"SELECT data FROM apps ORDER BY pkg"),rows(db,"SELECT data FROM events ORDER BY seq"),count(db),meta(db,"scan"),meta(db,"upload"),meta(db,"error"),meta(db,"baseline")=="yes")
    }
    @Synchronized fun scan(fresh: Map<String,JSONObject>, force: Boolean, nightly: String, includeSystem: Boolean, includePermissions: Boolean, allowed: ()->Boolean): Boolean {
        val db=writableDatabase
        db.beginTransaction()
        try {
            if (!allowed()) return false
            val at=nowIso()
            val old=rows(db,"SELECT data FROM apps").associateBy { it.getString("package") }
            val removed=db.rawQuery("SELECT pkg FROM removed",null).use { cur -> buildSet { while(cur.moveToNext()) add(cur.getString(0)) } }
            val hadBaseline=meta(db,"baseline")=="yes"
            val changes=Diff.changes(old,fresh,hadBaseline,removed)
            val nightDue=meta(db,"night")!=nightly
            for ((pkg,a) in fresh) {
                val prior=old[pkg]
                a.put("first_observed",if(prior!=null && prior.optLong("first_install_ms")==a.optLong("first_install_ms")) prior.optString("first_observed",at) else at)
                a.put("last_observed",at)
                db.insertWithOnConflict("apps",null,ContentValues().apply { put("pkg",pkg);put("data",a.toString()) },SQLiteDatabase.CONFLICT_REPLACE)
            }
            for (change in changes) {
                val e=JSONObject().put("event_id",UUID.randomUUID().toString()).put("observed_at",at)
                    .put("kind",change.kind).put("package",change.pkg).put("label",(change.after?:change.before)?.optString("label")?:change.pkg)
                    .put("before",change.before?:JSONObject.NULL).put("after",change.after?:JSONObject.NULL)
                db.insertOrThrow("events",null,ContentValues().apply { put("data",e.toString()) })
                if(change.kind=="removed") {
                    db.delete("apps","pkg=?",arrayOf(change.pkg))
                    db.insertWithOnConflict("removed",null,ContentValues().apply { put("pkg",change.pkg) },SQLiteDatabase.CONFLICT_IGNORE)
                }
            }
            put(db,"baseline","yes");put(db,"scan",at);put(db,"error","")
            db.insertOrThrow("scan_runs",null,ContentValues().apply { put("observed",at);put("result","success") })
            val dirty = !hadBaseline || changes.isNotEmpty() || nightDue || force
            if (dirty) {
                val id=UUID.randomUUID().toString()
                val stamp=DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss-SSS").withZone(ZoneOffset.UTC).format(Instant.parse(at))
                val path=stamp.take(10)+"/"+stamp+"_"+id.take(8)+".zip"
                val apps=rows(db,"SELECT data FROM apps ORDER BY pkg").filter { includeSystem || !it.optBoolean("system") }
                val events=rows(db,"SELECT data FROM events ORDER BY seq").filter { e ->
                    includeSystem || !(e.optJSONObject("after")?:e.optJSONObject("before"))?.optBoolean("system",false).let { it==true }
                }
                fun strip(a:JSONObject) { if(!includePermissions) a.remove("permissions") }
                apps.forEach(::strip)
                events.forEach { e -> e.optJSONObject("before")?.let(::strip);e.optJSONObject("after")?.let(::strip) }
                val payload=Reports.zip(Reports.generate(apps,events,id,meta(db,"epoch"),at,meta(db,"upload"),count(db)+1))
                db.insertOrThrow("queue",null,ContentValues().apply { put("id",id);put("path",path);put("payload",payload) })
                if(nightDue) put(db,"night",nightly)
            }
            if (!allowed()) return false
            db.setTransactionSuccessful()
            return dirty || count(db)>0
        } finally { db.endTransaction() }
    }
    @Synchronized fun next(): Pending? = readableDatabase.rawQuery("SELECT seq,id,path,payload FROM queue ORDER BY seq LIMIT 1",null).use { if(it.moveToFirst()) Pending(it.getLong(0),it.getString(1),it.getString(2),it.getBlob(3)) else null }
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
    }
    @Synchronized fun error(code: String, scan: Boolean=false) {
        val db=writableDatabase;put(db,"error",code)
        if(scan) db.insertOrThrow("scan_runs",null,ContentValues().apply { put("observed",nowIso());put("result",code) })
    }
    @Synchronized fun clearHistory() {
        val db=writableDatabase
        db.beginTransaction()
        try {
            require(count(db)==0) { "Pending uploads must be resolved first" }
            db.delete("events",null,null);db.delete("removed",null,null)
            put(db,"epoch",UUID.randomUUID().toString());put(db,"night","")
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }
}
