package com.androidappmonitor.app

import android.content.Context
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.io.ByteArrayInputStream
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

class SettingsStore(private val c: Context) {
    private val p=c.getSharedPreferences("settings",Context.MODE_PRIVATE)
    var consent: Boolean
        get()=p.getBoolean("consent",false)
        set(v){check(p.edit().putBoolean("consent",v).commit())}
    var enabled: Boolean
        get()=p.getBoolean("enabled",false)
        set(v){check(p.edit().putBoolean("enabled",v).putString("epoch",java.util.UUID.randomUUID().toString()).commit())}
    var wifi: Boolean
        get()=p.getBoolean("wifi",false)
        set(v){check(p.edit().putBoolean("wifi",v).putString("epoch",java.util.UUID.randomUUID().toString()).commit())}
    var launchScan: Boolean
        get()=p.getBoolean("launch_scan",true)
        set(v){check(p.edit().putBoolean("launch_scan",v).putString("epoch",java.util.UUID.randomUUID().toString()).commit())}
    val includeSystem:Boolean get()=Store.get(c).reportPolicy().system
    val includePermissions:Boolean get()=Store.get(c).reportPolicy().permissions
    var binding: String
        get()=p.getString("binding","") ?: ""
        set(v){check(p.edit().putString("binding",v).commit())}
    fun active()=consent && enabled
    fun epoch()=p.getString("epoch","") ?: ""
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
    fun hasCredentials()=prefs.contains("auth") || prefs.contains("pending")
    fun connected()=runCatching { read("auth") != null }.getOrDefault(false)
}
class DropboxFailure(val status:Int,val category:String):Exception("Dropbox "+status+" "+category)
class ReportConflict(message:String):Exception(message)
class MissingReport:Exception("Local report payload missing")

object DropboxHash {
    fun calculate(data:ByteArray):String = ByteArrayInputStream(data).use { calculate(it) }
    fun calculate(file:File):String = file.inputStream().use { calculate(it) }
    fun calculate(input:InputStream):String {
        val outer=MessageDigest.getInstance("SHA-256")
        val block=4*1024*1024
        val buffer=ByteArray(block)
        while(true) {
            var size=0
            while(size<block){val n=input.read(buffer,size,block-size);if(n<0)break;size+=n}
            if(size==0)break
            val inner=MessageDigest.getInstance("SHA-256")
            inner.update(buffer,0,size);outer.update(inner.digest())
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
            .appendQueryParameter("scope","files.metadata.read files.content.write files.content.read")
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
        val priorBinding=settings.binding
        check(settings.consent) {"Consent was withdrawn"}
        val client=DropboxHttp(token.getString("access_token")) { check(settings.consent) }
        val path=auth.getString("path")
        val root=client.metadata(path)
        require(root.optString(".tag")=="folder") {"The selected destination is not a folder"}
        val rootId=root.getString("id")
        val binding=destinationBinding(auth.getString("account"),path,rootId)
        val legacy=sha256((auth.getString("account")+"\n"+path.lowercase(java.util.Locale.ROOT)).toByteArray())
        require(priorBinding.isEmpty() || priorBinding==binding || priorBinding==legacy) {"Destination differs from the existing history; use the original account and folder"}
        auth.put("root_id",rootId)
        val device=path+"/"+deviceFolder(c)
        client.folder(device)
        val deviceId=client.metadata(device).getString("id")
        Store.get(c).pinDevice(deviceId)
        auth.put("device_id",deviceId)
        require(client.metadata(path).getString("id")==rootId) {"Destination changed during setup"}
        // Verify write access using only a generic marker, no app inventory.
        val marker="Android App Monitor connection test\n".toByteArray()
        client.upload(device+"/Connection_Test.txt",marker,immutable=true)
        settings.binding=binding
        vault.write("auth",auth)
        Store.get(c).setAuthRequired(false)
        vault.clear("pending")
    }
    fun adoptLatest(c:Context) {
        val settings=SettingsStore(c)
        check(settings.consent && !settings.active()){"Pause monitoring before recovery"}
        val auth=Vault(c).read("auth")?:error("Connect Dropbox first")
        val epoch=settings.epoch()
        val client=DropboxHttp(refresh(auth)){check(settings.consent && !settings.active() && settings.epoch()==epoch && Jobs.networkAllowed(c))}
        val root=auth.getString("path")+"/"+deviceFolder(c)
        require(client.metadata(auth.getString("path")).getString("id")==auth.getString("root_id"))
        client.requireFolderId(root,auth.getString("device_id"))
        val store=Store.get(c)
        store.pinDevice(auth.getString("device_id"))
        val hashes=client.validateLatest(root)
        require(client.metadata(root).getString("id")==auth.getString("device_id"))
        check(settings.epoch()==epoch && !settings.active())
        store.adopt(hashes)
    }
    fun restoreLatest(c:Context,archive:String){
        require(ReportIntegrity.archivePath(archive)){"Use an Archive date/filename path"}
        val s=SettingsStore(c)
        check(s.consent && !s.active()){"Pause monitoring before restore"}
        val auth=Vault(c).read("auth")?:error("Connect Dropbox first")
        val epoch=s.epoch()
        val store=Store.get(c)
        val client=DropboxHttp(refresh(auth)){check(s.consent && !s.active() && s.epoch()==epoch && Jobs.networkAllowed(c))}
        val root=auth.getString("path")+"/"+deviceFolder(c)
        fun checkRoot(){client.requireFolderId(auth.getString("path"),auth.getString("root_id"));client.requireFolderId(root,auth.getString("device_id"))}
        checkRoot()
        store.pinDevice(auth.getString("device_id"))
        val temp=File.createTempFile("restore-",".zip",c.cacheDir)
        try{
            val meta=client.downloadArchive(root+"/Archive/"+archive,temp)
            val report=ReportIntegrity.validate(temp)
            require(report.archiveHash==meta.getString("content_hash")){"Archive download changed"}
            require(store.reportPolicy().allows(report.status)){"Archive includes data outside current report preferences"}
            val suffix=archive.substringAfterLast('_').removeSuffix(".zip")
            if(suffix.matches(Regex("[0-9a-f]{8}")))require(report.status.getString("generation_id").startsWith(suffix)){"Archive identity mismatch"}
            client.folder(root+"/Latest")
            // Preflight every target before writing anything. Missing targets may be recreated only in this explicit restore.
            val planned=linkedMapOf<String,String?>()
            val targetHashes=linkedMapOf<String,String>()
            java.util.zip.ZipFile(temp).use{zip->
                for(name in ReportIntegrity.names){
                    val target=report.entryHashes.getValue(name)
                    targetHashes[name]=target
                    planned[name]=client.restoreExpected(root+"/Latest/"+name,store.expected(name),target)
                }
                val marker=ReportIntegrity.committed(report.status,archive,null,true)
                val markerHash=DropboxHash.calculate(marker)
                var recognizedMarker:String?=null
                client.readMarker(root+"/Latest/Sync_Status.json")?.let{(existing,hash)->
                    if(ReportIntegrity.markerMatches(report.status,existing,archive))recognizedMarker=hash
                }
                planned["Sync_Status.json"]=client.restoreExpected(root+"/Latest/Sync_Status.json",store.expected("Sync_Status.json")?:recognizedMarker,markerHash)
                for(name in ReportIntegrity.names){
                    checkRoot()
                    val hash=client.uploadEntry(root+"/Latest/"+name,zip,name,planned[name],targetHashes.getValue(name))
                    require(hash==targetHashes.getValue(name))
                    store.rememberRemote(name,hash)
                }
                checkRoot()
                val mh=client.upload(root+"/Latest/Sync_Status.json",marker,false,planned["Sync_Status.json"])
                store.rememberRemote("Sync_Status.json",mh)
                targetHashes["Sync_Status.json"]=mh
            }
            checkRoot()
            client.verifyHash(root+"/Archive/"+archive,report.archiveHash)
            for((name,hash) in targetHashes)client.verifyHash(root+"/Latest/"+name,hash)
            store.adopt(targetHashes)
        }finally{temp.delete()}
    }
    fun disconnect(c:Context):Boolean {
        val vault=Vault(c);val old=runCatching { vault.read("auth") }.getOrNull()
        var revoked=old==null && !vault.hasCredentials()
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
    fun destinationBinding(account:String,path:String,rootId:String)=sha256((account+"\n"+path.lowercase(java.util.Locale.ROOT)+"\n"+rootId).toByteArray())
    fun refresh(auth:JSONObject):String = DropboxHttp.token(mapOf("grant_type" to "refresh_token","refresh_token" to auth.getString("refresh"),"client_id" to auth.getString("key"))).getString("access_token")
}

class DropboxHttp(private val access:String,private val guard:()->Unit) {
    companion object {
        private fun request(url:String,body:ByteArray,headers:Map<String,String>):JSONObject = requestStream(url,body.size.toLong(),{ByteArrayInputStream(body)},headers)
        private fun requestStream(url:String,size:Long,open:()->InputStream,headers:Map<String,String>):JSONObject {
            val conn=URL(url).openConnection() as HttpURLConnection
            try {
                conn.requestMethod="POST";conn.instanceFollowRedirects=false;conn.connectTimeout=20000;conn.readTimeout=30000
                conn.doOutput=true;headers.forEach { (k,v)->conn.setRequestProperty(k,v) }
                conn.setFixedLengthStreamingMode(size)
                conn.outputStream.use { out -> open().use { it.copyTo(out) } }
                val status=conn.responseCode
                val stream=if(status in 200..299) conn.inputStream else conn.errorStream
                val raw=stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                if(status !in 200..299) {
                    // Only coarse categories are stored, never error payloads or paths/tokens.
                    val error=runCatching{JSONObject(raw).optJSONObject("error")}.getOrNull()
                    val tag=error?.optString(".tag")
                    val nested=if(tag=="path" || tag=="path_lookup")error?.optJSONObject(tag)?.optString(".tag") else null
                    throw DropboxFailure(status,when{nested=="not_found"->"not_found";nested=="conflict"||tag=="conflict"->"conflict";tag in setOf("path","path_lookup","path_write")->"path_error";tag=="invalid_access_token"->"authorization";else->"request"})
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
    private fun existing(path:String):JSONObject? = try { metadata(path) } catch(e:DropboxFailure) { if(e.status==409 && e.category=="not_found") null else throw e }
    fun requireFolderId(path:String,id:String){
        val item=existing(path)
        if(item==null || item.optString(".tag")!="folder" || item.optString("id")!=id)throw ReportConflict("Destination folder identity changed or missing")
    }
    fun verifyHash(path:String,hash:String){
        val item=existing(path)
        if(item==null || item.optString(".tag")!="file" || item.optString("content_hash")!=hash)throw ReportConflict("Remote report missing or changed during verification")
    }
    fun restoreExpected(path:String,known:String?,target:String):String?{
        val item=existing(path)?:return null
        if(item.optString(".tag")!="file")throw ReportConflict("Unrelated item at report path")
        val hash=item.getString("content_hash")
        if(!RemoteWritePolicy.restoreAllowed(hash,known,target))throw ReportConflict("Unrecognized report; move it out of Latest manually before restoring")
        return hash
    }
    fun downloadArchive(path:String,file:File):JSONObject=download(path){input->file.outputStream().use{input.copyTo(it)}}
    fun readMarker(path:String):Pair<JSONObject,String>?{
        if(existing(path)==null)return null
        var raw=byteArrayOf()
        val meta=download(path){raw=ReportIntegrity.readSmall(it)}
        val hash=DropboxHash.calculate(raw)
        require(meta.getString("content_hash")==hash)
        return runCatching{JSONObject(String(raw,Charsets.UTF_8))}.getOrNull()?.let{it to hash}
    }
    fun folder(path:String) {
        val prior=existing(path)
        if(prior!=null) { if(prior.optString(".tag")!="folder")throw ReportConflict("Folder path conflict");return }
        try { rpc("files/create_folder_v2",JSONObject().put("path",path).put("autorename",false)) }
        catch(e:DropboxFailure) { if(e.status!=409)throw e;if(existing(path)?.optString(".tag")!="folder")throw ReportConflict("Folder creation conflict") }
    }
    // Read only the fixed report filenames in the authorized device folder.
    private fun download(path:String,consume:(InputStream)->Unit):JSONObject {
        guard()
        val arg=JSONObject().put("path",path).toString().map{if(it.code>127)"\\u%04x".format(it.code)else it.toString()}.joinToString("")
        val conn=URL("https://content.dropboxapi.com/2/files/download").openConnection() as HttpURLConnection
        try{
            conn.requestMethod="POST";conn.instanceFollowRedirects=false;conn.connectTimeout=20000;conn.readTimeout=30000
            conn.setRequestProperty("Authorization","Bearer "+access)
            conn.setRequestProperty("Dropbox-API-Arg",arg)
            val code=conn.responseCode
            if(code !in 200..299)throw DropboxFailure(code,"download")
            val meta=JSONObject(conn.getHeaderField("Dropbox-API-Result")?:error("Missing Dropbox metadata"))
            conn.inputStream.use{consume(it)}
            guard()
            return meta
        }finally{conn.disconnect()}
    }
    fun validateLatest(root:String):Map<String,String>{
        val names=ReportIntegrity.names
        val markerPath=root+"/Latest/Sync_Status.json"
        var marker=byteArrayOf()
        val markerMeta=download(markerPath){input->marker=ReportIntegrity.readSmall(input)}
        val status=JSONObject(String(marker,Charsets.UTF_8))
        require(status.optInt("schema")==1 && status.optString("state")=="committed")
        require(runCatching{java.util.UUID.fromString(status.getString("generation_id"))}.isSuccess)
        val archive=status.getString("archive_path")
        require(archive.startsWith("Archive/") && ReportIntegrity.archivePath(archive.removePrefix("Archive/")))
        require(metadata(root+"/"+archive).optString(".tag")=="file")
        val checks=status.getJSONObject("sha256")
        require(checks.keys().asSequence().toSet()==names.toSet())
        val hashes=linkedMapOf<String,String>()
        for(name in names){
            val digest=MessageDigest.getInstance("SHA-256")
            val meta=download(root+"/Latest/"+name){input->
                val buffer=ByteArray(65536)
                while(true){val n=input.read(buffer);if(n<0)break;digest.update(buffer,0,n)}
            }
            val actual=digest.digest().joinToString(""){"%02x".format(it.toInt() and 255)}
            require(actual==checks.getString(name)){"Latest report checksum mismatch; restore the committed set first"}
            hashes[name]=meta.getString("content_hash")
        }
        hashes["Sync_Status.json"]=DropboxHash.calculate(marker)
        require(markerMeta.getString("content_hash")==hashes["Sync_Status.json"])
        for((name,hash) in hashes)require(metadata(root+"/Latest/"+name).optString("content_hash")==hash){"Latest changed during validation"}
        return hashes
    }
    fun upload(path:String,data:ByteArray,immutable:Boolean,expected:String?=null):String = uploadStream(path,data.size.toLong(),{ByteArrayInputStream(data)},DropboxHash.calculate(data),immutable,expected)
    fun upload(path:String,file:File,immutable:Boolean,expected:String?=null):String = uploadStream(path,file.length(),{file.inputStream()},DropboxHash.calculate(file),immutable,expected)
    fun uploadEntry(path:String,zip:java.util.zip.ZipFile,name:String,expected:String?,validatedHash:String):String {
        val entry=zip.getEntry(name)?:throw CorruptReport()
        val open={zip.getInputStream(entry)}
        val hash=open().use{DropboxHash.calculate(it)}
        if(hash!=validatedHash)throw CorruptReport()
        return uploadStream(path,entry.size,open,validatedHash,false,expected)
    }
    private fun uploadStream(path:String,size:Long,open:()->InputStream,hash:String,immutable:Boolean,expected:String?):String {
        guard()
        val previous=existing(path)
        if(previous!=null) {
            if(previous.optString(".tag")!="file")throw ReportConflict("File path conflict")
            if(previous.optString("content_hash")==hash) return hash
            if(!RemoteWritePolicy.mayWrite(previous.optString("content_hash"),expected,hash,immutable))throw ReportConflict("Remote report conflict; existing content differs")
        }
        if(previous==null && !RemoteWritePolicy.mayWrite(null,expected,hash,immutable))throw ReportConflict("Previously published report is missing")
        val mode:Any=if(previous==null) "add" else JSONObject().put(".tag","update").put("update",previous.getString("rev"))
        val arg=JSONObject().put("path",path).put("mode",mode).put("autorename",false).put("strict_conflict",true)
        // Dropbox requires ASCII in HTTP header; encode non-ASCII code units.
        val ascii=arg.toString().map { if(it.code>127) "\\u%04x".format(it.code) else it.toString() }.joinToString("")
        guard()
        val response=try{if(size<=150_000_000L) requestStream("https://content.dropboxapi.com/2/files/upload",size,open,
            mapOf("Authorization" to "Bearer "+access,"Content-Type" to "application/octet-stream","Dropbox-API-Arg" to ascii))
        else uploadSession(size,open,arg)}catch(e:DropboxFailure){if(e.status==409 && e.category in setOf("conflict","not_found","path_error"))throw ReportConflict("Remote report revision or destination conflict");throw e}
        if(response.optString("content_hash")!=hash)throw ReportConflict("Dropbox content verification failed")
        return hash
    }
    // Interrupted sessions restart on the next attempt. The destination is never
    // committed until all bytes are sent, and its prior revision is still checked.
    private fun uploadSession(size:Long,open:()->InputStream,commit:JSONObject):JSONObject {
        fun send(method:String,arg:JSONObject,bytes:ByteArray):JSONObject{
            guard()
            val header=arg.toString().map{if(it.code>127)"\\u%04x".format(it.code)else it.toString()}.joinToString("")
            return request("https://content.dropboxapi.com/2/files/"+method,bytes,mapOf("Authorization" to "Bearer "+access,"Content-Type" to "application/octet-stream","Dropbox-API-Arg" to header))
        }
        val session=send("upload_session/start",JSONObject().put("close",false),byteArrayOf()).getString("session_id")
        var offset=0L
        fun cursor()=JSONObject().put("session_id",session).put("offset",offset)
        open().use{input->
            val buffer=ByteArray(4*1024*1024)
            while(offset<size){
                val target=minOf(buffer.size.toLong(),size-offset).toInt()
                var n=0
                while(n<target){val count=input.read(buffer,n,target-n);check(count>0){"Report changed while uploading"};n+=count}
                send("upload_session/append_v2",JSONObject().put("cursor",cursor()).put("close",false),if(n==buffer.size)buffer else buffer.copyOf(n))
                offset+=n
            }
            check(input.read()==-1){"Report changed while uploading"}
        }
        return send("upload_session/finish",JSONObject().put("cursor",cursor()).put("commit",commit),byteArrayOf())
    }
    fun revoke(){guard();request("https://api.dropboxapi.com/2/auth/token/revoke",byteArrayOf(),mapOf("Authorization" to "Bearer "+access))}
}
