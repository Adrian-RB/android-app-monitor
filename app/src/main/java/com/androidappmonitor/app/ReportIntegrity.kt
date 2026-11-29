package com.androidappmonitor.app

import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.time.LocalDate
import java.util.UUID
import java.util.zip.CRC32
import java.util.zip.ZipFile

data class ReportPolicy(val system:Boolean,val permissions:Boolean){
    fun allows(status:JSONObject):Boolean =
        (system || status.has("include_system") && !status.isNull("include_system") && status.opt("include_system")==false) &&
        (permissions || status.has("include_permissions") && !status.isNull("include_permissions") && status.opt("include_permissions")==false)
}
data class NightGap(val first:String,val last:String)
object NightlyGaps{
    // Only intervals crossed going forward in local calendar time. No synthetic inventory.
    fun between(high:String,today:String,priorUnfulfilled:Boolean):List<NightGap>{
        if(high.isBlank() || today<=high)return emptyList()
        val first=LocalDate.parse(high).plusDays(if(priorUnfulfilled)0L else 1L)
        val last=LocalDate.parse(today).minusDays(1)
        return if(first>last)emptyList()else listOf(NightGap(first.toString(),last.toString()))
    }
}
data class ValidatedReport(val status:JSONObject,val archiveHash:String,val entryHashes:Map<String,String>)
class CorruptReport:Exception("Missing or invalid local report")
object ReportIntegrity{
    val names=listOf("Current_Apps.csv","New_Apps.csv","Removed_Apps.csv","Updated_Apps.csv","All_Changes.csv","Permissions.csv","Summary.txt")
    val allNames=names+"Sync_Status.json"
    private val archivePattern=Regex("([0-9]{4}-[0-9]{2}-[0-9]{2})/([0-9]{4}-[0-9]{2}-[0-9]{2})_[0-9]{2}-[0-9]{2}-[0-9]{2}(?:-[0-9]{3})?(?:_[0-9a-f]{8})?\\.zip")
    fun archivePath(path:String):Boolean{
        val m=archivePattern.matchEntire(path)?:return false
        return m.groupValues[1]==m.groupValues[2] && runCatching{LocalDate.parse(m.groupValues[1])}.isSuccess
    }
    fun readSmall(input:InputStream):ByteArray {
        val output=java.io.ByteArrayOutputStream()
        val buffer=ByteArray(8192)
        while(true){val n=input.read(buffer);if(n<0)break;require(output.size()+n<=2*1024*1024){"Oversized report marker"};output.write(buffer,0,n)}
        return output.toByteArray()
    }
    fun validate(file:File,expectedId:String?=null,expectedHash:String=""):ValidatedReport{
        try{
            require(file.isFile)
            val archiveHash=DropboxHash.calculate(file)
            require(expectedHash.isEmpty() || archiveHash==expectedHash)
            ZipFile(file).use{zip->
                val entries=zip.entries().asSequence().toList()
                require(entries.size==allNames.size && entries.map{it.name}.toSet()==allNames.toSet() && entries.none{it.isDirectory})
                val marker=zip.getEntry("Sync_Status.json")
                val raw=zip.getInputStream(marker).use(::readSmall)
                require(CRC32().apply{update(raw)}.value==marker.crc && raw.size.toLong()==marker.size)
                val status=JSONObject(String(raw,Charsets.UTF_8))
                require(status.optInt("schema")==1 && status.optString("state")=="snapshot")
                val id=status.getString("generation_id")
                require(UUID.fromString(id).toString()==id && (expectedId==null || id==expectedId))
                require(status.getString("history_epoch").isNotBlank())
                val checks=status.getJSONObject("sha256")
                require(checks.keys().asSequence().toSet()==names.toSet())
                val entryHashes=linkedMapOf<String,String>()
                for(name in names){
                    val entry=zip.getEntry(name)
                    val sha=MessageDigest.getInstance("SHA-256");val crc=CRC32();var size=0L
                    val block=MessageDigest.getInstance("SHA-256");val outer=MessageDigest.getInstance("SHA-256")
                    var blockSize=0
                    zip.getInputStream(entry).use{input->
                        val b=ByteArray(65536)
                        while(true){
                            val n=input.read(b);if(n<0)break
                            sha.update(b,0,n);crc.update(b,0,n);size+=n
                            var offset=0
                            while(offset<n){
                                val count=minOf(n-offset,4*1024*1024-blockSize)
                                block.update(b,offset,count);blockSize+=count;offset+=count
                                if(blockSize==4*1024*1024){outer.update(block.digest());blockSize=0}
                            }
                        }
                    }
                    if(blockSize>0)outer.update(block.digest())
                    require(size==entry.size && crc.value==entry.crc)
                    require(sha.digest().joinToString(""){"%02x".format(it.toInt() and 255)}==checks.getString(name))
                    entryHashes[name]=outer.digest().joinToString(""){"%02x".format(it.toInt() and 255)}
                }
                return ValidatedReport(status,archiveHash,entryHashes)
            }
        }catch(e:Exception){throw CorruptReport()}
    }
    fun committed(snapshot:JSONObject,archive:String,stamp:String?,restored:Boolean=false):ByteArray{
        require(archivePath(archive))
        val marker=JSONObject(snapshot.toString()).put("state","committed").put("archive_path","Archive/"+archive)
        if(stamp!=null)marker.put("publication_started_at",stamp).put("publication_marker_at",stamp)
        if(restored)marker.put("restored_from_archive",true)
        return marker.toString(2).toByteArray(Charsets.UTF_8)
    }
    fun markerMatches(snapshot:JSONObject,committed:JSONObject,archive:String):Boolean =
        committed.optString("state")=="committed" && committed.optInt("schema")==1 &&
        committed.optString("archive_path")=="Archive/"+archive &&
        committed.optString("generation_id")==snapshot.optString("generation_id") &&
        committed.optString("history_epoch")==snapshot.optString("history_epoch") &&
        names.all{committed.optJSONObject("sha256")?.optString(it)==snapshot.getJSONObject("sha256").getString(it)}
}

object RemoteWritePolicy{
    // Null actual means no remote item; an unrelated folder is handled separately.
    fun mayWrite(actual:String?,known:String?,target:String,immutable:Boolean):Boolean =
        actual==target || (actual==null && known==null) || (!immutable && actual!=null && actual==known)
    fun restoreAllowed(actual:String?,known:String?,target:String):Boolean =
        actual==null || actual==known || actual==target
}
