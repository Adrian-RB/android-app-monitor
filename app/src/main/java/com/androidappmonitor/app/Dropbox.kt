package com.androidappmonitor.app

import android.content.Context
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.net.URL
import java.net.URLEncoder
import java.net.HttpURLConnection
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SettingsStore(c: Context) {
    private val p=c.getSharedPreferences("settings",Context.MODE_PRIVATE)
    var consent: Boolean
        get()=p.getBoolean("consent",false)
        set(v){p.edit().putBoolean("consent",v).commit()}
    var enabled: Boolean
        get()=p.getBoolean("enabled",false)
        set(v){p.edit().putBoolean("enabled",v).commit()}
    var wifi: Boolean
        get()=p.getBoolean("wifi",false)
        set(v){p.edit().putBoolean("wifi",v).commit()}
    var launchScan: Boolean
        get()=p.getBoolean("launch_scan",true)
        set(v){p.edit().putBoolean("launch_scan",v).commit()}
    var includeSystem: Boolean
        get()=p.getBoolean("system",true)
        set(v){p.edit().putBoolean("system",v).commit()}
    var includePermissions: Boolean
        get()=p.getBoolean("permissions",true)
        set(v){p.edit().putBoolean("permissions",v).commit()}
    var binding: String
        get()=p.getString("binding","") ?: ""
        set(v){p.edit().putString("binding",v).commit()}
    fun active()=consent && enabled
}

private fun b64(b:ByteArray)=Base64.encodeToString(b,Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
private fun un64(s:String)=Base64.decode(s,Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
class Vault(c: Context) {
    private val prefs=c.getSharedPreferences("vault",Context.MODE_PRIVATE)
    private val alias="android-app-monitor-vault-v1"
    private fun key():SecretKey = synchronized(Vault::class.java) {
        val ks=KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias,null) as? SecretKey) ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
    }
    fun write(name:String,data:JSONObject) {
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,key());cipher.updateAAD(name.toByteArray())
        val encoded=b64(cipher.iv)+"."+b64(cipher.doFinal(data.toString().toByteArray()))
        check(prefs.edit().putString(name,encoded).commit())
    }
    fun read(name:String):JSONObject? {
        val raw=prefs.getString(name,null) ?: return null
        val parts=raw.split("."); require(parts.size==2)
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,key(),GCMParameterSpec(128,un64(parts[0])));cipher.updateAAD(name.toByteArray())
        return JSONObject(String(cipher.doFinal(un64(parts[1])),Charsets.UTF_8))
    }
    fun clear(name:String){check(prefs.edit().remove(name).commit())}
    fun connected()=runCatching { read("auth") != null }.getOrDefault(false)
}
class DropboxFailure(val status:Int,val category:String):Exception("Dropbox "+status+" "+category)

object DropboxHash {
    fun calculate(data:ByteArray):String {
        val outer=MessageDigest.getInstance("SHA-256")
        val block=4*1024*1024
        var offset=0
        while(offset<data.size) {
            val size=minOf(block,data.size-offset)
            val inner=MessageDigest.getInstance("SHA-256")
            inner.update(data,offset,size);outer.update(inner.digest());offset+=size
        }
        return outer.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
    }
}
object OAuth {
    fun random()=b64(ByteArray(48).also { SecureRandom().nextBytes(it) })
    fun challenge(verifier:String)=b64(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))
    fun start(c:Context,key:String,path:String):Uri {
        require(key.matches(Regex("[A-Za-z0-9_-]{5,128}"))) {"Enter a valid Dropbox app key"}
        require(validPath(path)) {"Enter an existing Dropbox folder path beginning with /"}
        val verifier=random()
        Vault(c).write("pending",JSONObject().put("key",key).put("path",path).put("verifier",verifier).put("created",System.currentTimeMillis()))
        return Uri.parse("https://www.dropbox.com/oauth2/authorize").buildUpon()
            .appendQueryParameter("client_id",key).appendQueryParameter("response_type","code")
            .appendQueryParameter("code_challenge",challenge(verifier)).appendQueryParameter("code_challenge_method","S256")
            .appendQueryParameter("token_access_type","offline")
            .appendQueryParameter("scope","files.metadata.read files.content.write")
            .build()
    }
    fun validPath(path:String):Boolean = path.startsWith("/") && path.length in 2..512 &&
        path.split('/').drop(1).all { it.isNotBlank() && it!="." && it!=".." && it.none { ch->ch.code<32 || ch=='\\' } }
    fun finish(c:Context,code:String) {
        val vault=Vault(c)
        val pending=vault.read("pending") ?: error("Start Dropbox authorization first")
        require(System.currentTimeMillis()-pending.getLong("created") in 0..900000L) {"Authorization expired; start again"}
        val token=DropboxHttp.token(mapOf("grant_type" to "authorization_code","code" to code.trim(),
            "client_id" to pending.getString("key"),"code_verifier" to pending.getString("verifier")))
        val auth=JSONObject().put("key",pending.getString("key")).put("path",pending.getString("path"))
            .put("account",token.getString("account_id")).put("refresh",token.getString("refresh_token"))
        val settings=SettingsStore(c)
        val binding=sha256((auth.getString("account")+"\n"+auth.getString("path").lowercase(java.util.Locale.ROOT)).toByteArray())
        require(settings.binding.isEmpty() || settings.binding==binding) {"Destination differs from the existing history; use the original account and folder"}
        check(settings.consent) {"Consent was withdrawn"}
        val client=DropboxHttp(token.getString("access_token")) { check(settings.consent) }
        val path=auth.getString("path")
        val root=client.metadata(path)
        require(root.optString(".tag")=="folder") {"The selected destination is not a folder"}
        val device=path+"/"+deviceFolder(c)
        client.folder(device)
        // Verify write access using only a generic marker, no app inventory.
        val marker="Android App Monitor connection test\n".toByteArray()
        client.upload(device+"/Connection_Test.txt",marker,immutable=true)
        settings.binding=binding
        vault.write("auth",auth)
        vault.clear("pending")
    }
    fun disconnect(c:Context):Boolean {
        val vault=Vault(c);val old=runCatching { vault.read("auth") }.getOrNull()
        var revoked=old==null
        try {
            if(old!=null){
                val access=refresh(old)
                DropboxHttp(access){}.revoke()
                revoked=true
            }
        } catch(_:Exception) { revoked=false }
        finally { vault.clear("auth");vault.clear("pending") }
        return revoked
    }
    fun refresh(auth:JSONObject):String = DropboxHttp.token(mapOf("grant_type" to "refresh_token","refresh_token" to auth.getString("refresh"),"client_id" to auth.getString("key"))).getString("access_token")
}

class DropboxHttp(private val access:String,private val guard:()->Unit) {
    companion object {
        private fun request(url:String,body:ByteArray,headers:Map<String,String>):JSONObject {
            val conn=URL(url).openConnection() as HttpURLConnection
            try {
                conn.requestMethod="POST";conn.instanceFollowRedirects=false;conn.connectTimeout=20000;conn.readTimeout=30000
                conn.doOutput=true;headers.forEach { (k,v)->conn.setRequestProperty(k,v) }
                conn.setFixedLengthStreamingMode(body.size)
                conn.outputStream.use { it.write(body) }
                val status=conn.responseCode
                val stream=if(status in 200..299) conn.inputStream else conn.errorStream
                val raw=stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                if(status !in 200..299) {
                    // Only coarse categories are stored, never error payloads or paths/tokens.
                    val tag=runCatching { JSONObject(raw).optJSONObject("error")?.optString(".tag") }.getOrNull()
                    throw DropboxFailure(status, when(tag) {"path"->"path";"path_lookup"->"path_lookup";"invalid_access_token"->"authorization";else->"request"})
                }
                return if(raw.isBlank()) JSONObject() else JSONObject(raw)
            } finally { conn.disconnect() }
        }
        fun token(values:Map<String,String>):JSONObject {
            val body=values.entries.joinToString("&") { (k,v)->URLEncoder.encode(k,"UTF-8")+"="+URLEncoder.encode(v,"UTF-8") }.toByteArray()
            return request("https://api.dropboxapi.com/oauth2/token",body,mapOf("Content-Type" to "application/x-www-form-urlencoded"))
        }
    }
    private fun rpc(method:String,arg:JSONObject):JSONObject {
        guard()
        return request("https://api.dropboxapi.com/2/"+method,arg.toString().toByteArray(),mapOf("Authorization" to "Bearer "+access,"Content-Type" to "application/json"))
    }
    fun metadata(path:String)=rpc("files/get_metadata",JSONObject().put("path",path))
    private fun existing(path:String):JSONObject? = try { metadata(path) } catch(e:DropboxFailure) { if(e.status==409 && e.category=="path") null else throw e }
    fun folder(path:String) {
        val prior=existing(path)
        if(prior!=null) { require(prior.optString(".tag")=="folder") {"Folder path conflict"};return }
        try { rpc("files/create_folder_v2",JSONObject().put("path",path).put("autorename",false)) }
        catch(e:DropboxFailure) { if(e.status!=409 || existing(path)?.optString(".tag")!="folder") throw e }
    }
    fun upload(path:String,data:ByteArray,immutable:Boolean) {
        guard()
        val hash=DropboxHash.calculate(data)
        val previous=existing(path)
        if(previous!=null) {
            require(previous.optString(".tag")=="file") {"File path conflict"}
            if(previous.optString("content_hash")==hash) return
            require(!immutable) {"Archive conflict; existing content differs"}
        }
        val mode:Any=if(previous==null) "add" else JSONObject().put(".tag","update").put("update",previous.getString("rev"))
        val arg=JSONObject().put("path",path).put("mode",mode).put("autorename",false).put("strict_conflict",true)
        // Dropbox requires ASCII in HTTP header; encode non-ASCII code units.
        val ascii=arg.toString().map { if(it.code>127) "\\u%04x".format(it.code) else it.toString() }.joinToString("")
        guard()
        val response=request("https://content.dropboxapi.com/2/files/upload",data,
            mapOf("Authorization" to "Bearer "+access,"Content-Type" to "application/octet-stream","Dropbox-API-Arg" to ascii))
        check(response.optString("content_hash")==hash) {"Dropbox content verification failed"}
    }
    fun revoke(){rpc("auth/token/revoke",JSONObject())}
}
