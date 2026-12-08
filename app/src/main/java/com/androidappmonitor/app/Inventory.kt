package com.androidappmonitor.app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import org.json.JSONObject
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneId
import java.time.LocalDate

fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
fun nowIso(): String = Instant.now().toString()
fun nightDate(): String = LocalDate.now(ZoneId.systemDefault()).toString()
fun deviceFolder(c: Context): String {
    val id = Settings.Secure.getString(c.contentResolver, Settings.Secure.ANDROID_ID)
    require(!id.isNullOrBlank()) { "Android installation ID unavailable" }
    // A stable prefix; no raw identifier or hardware serial is retained.
    return "Android_" + sha256(("android-app-monitor:ssaid:" + id).toByteArray()).take(24)
}

data class AppRow(val pkg: String, val data: JSONObject)
data class Change(val kind: String, val pkg: String, val before: JSONObject?, val after: JSONObject?)
object Diff {
    private val fields = mapOf(
        "updated" to listOf("version_name", "version_code", "last_update_ms"),
        "enabled" to listOf("enabled"),
        "permissions" to listOf("permissions"),
        "metadata" to listOf("label","installer","system","target_sdk","launcher")
    )
    fun permissionChanged(a:JSONObject?,b:JSONObject?):Boolean {
        if(a==null || b==null)return false
        val ak=a.keys().asSequence().toSet();val bk=b.keys().asSequence().toSet()
        if(ak!=bk)return true
        return ak.any { !a.isNull(it) && !b.isNull(it) && a.opt(it)!=b.opt(it) }
    }
    fun lastKnown(previous:JSONObject?,observed:JSONObject):JSONObject {
        val out=JSONObject(observed.toString())
        if(previous==null || previous.optLong("first_install_ms")!=observed.optLong("first_install_ms"))return out
        for(key in fields.values.flatten().filter{it!="permissions"}){
            if(out.isNull(key) && !previous.isNull(key))out.put(key,previous.get(key))
        }
        val p=out.optJSONObject("permissions")
        val prior=previous.optJSONObject("permissions")
        if(p==null && prior!=null)out.put("permissions",JSONObject(prior.toString()))
        else if(p!=null && prior!=null)for(k in p.keys().asSequence().toList())if(p.isNull(k)&&!prior.isNull(k))p.put(k,prior.get(k))
        return out
    }
    fun changes(old: Map<String, JSONObject>, fresh: Map<String, JSONObject>, baseline: Boolean, removed: Set<String>): List<Change> {
        if (!baseline) return emptyList()
        val result = mutableListOf<Change>()
        for ((pkg, next) in fresh.toSortedMap()) {
            val prev = old[pkg]
            if (prev == null) { result += Change(if (pkg in removed) "reinstalled" else "installed",pkg,null,next); continue }
            if (!prev.isNull("first_install_ms") && !next.isNull("first_install_ms") &&
                prev.optLong("first_install_ms") != next.optLong("first_install_ms")) {
                result += Change("reinstalled",pkg,prev,next); continue
            }
            for ((kind,keys) in fields) {
                fun differs(key:String)=!prev.isNull(key) && !next.isNull(key) && prev.opt(key).toString()!=next.opt(key).toString()
                val versionChanged=differs("version_name") || differs("version_code")
                val changed=when(kind){
                    "updated" -> versionChanged
                    "metadata" -> keys.any(::differs) || (!versionChanged && differs("last_update_ms"))
                    "permissions" -> permissionChanged(prev.optJSONObject("permissions"),next.optJSONObject("permissions"))
                    else -> keys.any(::differs)
                }
                if(changed) result += Change(kind,pkg,prev,next)
            }
        }
        for (pkg in (old.keys - fresh.keys).sorted()) result += Change("removed",pkg,old[pkg],null)
        return result
    }
}

@Suppress("DEPRECATION")
fun inventory(c: Context): Map<String, JSONObject> {
    val pm = c.packageManager
    val flags = PackageManager.GET_PERMISSIONS or PackageManager.MATCH_DISABLED_COMPONENTS
    // Fail the entire scan on unexpected enumeration/read errors; never treat partial results as removals.
    val packages = pm.getInstalledPackages(flags)
    require(packages.any { it.packageName == c.packageName }) { "Package visibility check failed" }
    val result = sortedMapOf<String, JSONObject>()
    for (p in packages) {
        val a = p.applicationInfo ?: error("Missing application record")
        val permissions = JSONObject()
        p.requestedPermissions?.forEachIndexed { i, name ->
            val f = p.requestedPermissionsFlags?.getOrNull(i)
            permissions.put(name, if (f == null) JSONObject.NULL else (f and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0)
        }
        val installer = try {
            if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(p.packageName).installingPackageName
            else pm.getInstallerPackageName(p.packageName)
        } catch (_: PackageManager.NameNotFoundException) { null } catch (_: SecurityException) { null }
        val data = JSONObject()
            .put("label", a.loadLabel(pm).toString())
            .put("package", p.packageName)
            .put("version_name", p.versionName ?: JSONObject.NULL)
            .put("version_code", if (Build.VERSION.SDK_INT >= 28) p.longVersionCode else p.versionCode.toLong())
            .put("first_install_ms", p.firstInstallTime)
            .put("last_update_ms", p.lastUpdateTime)
            .put("system", a.flags and ApplicationInfo.FLAG_SYSTEM != 0)
            .put("enabled", a.enabled)
            .put("installer", installer ?: JSONObject.NULL)
            .put("target_sdk", a.targetSdkVersion)
            .put("launcher", pm.getLaunchIntentForPackage(p.packageName) != null)
            .put("permissions", JSONObject(permissions.keys().asSequence().sorted().associateWith { permissions.get(it) }))
        result[p.packageName] = data
    }
    val confirm=pm.getInstalledPackages(flags).map { it.packageName }.toSet()
    require(confirm==result.keys) {"Package inventory changed during scan; retry"}
    return result
}
fun sourceLabel(installer: String): String = when (installer) {
    "com.android.vending" -> "Google Play Store"
    "com.sec.android.app.samsungapps" -> "Samsung Galaxy Store"
    "com.amazon.venezia" -> "Amazon Appstore"
    "com.android.packageinstaller", "com.google.android.packageinstaller" -> "Package installer"
    "", "null" -> "Unknown"
    else -> "Unrecognized installer: " + installer
}
