package com.androidappmonitor.app

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.UUID

class ReportIntegrityTest {
    private val id=UUID.randomUUID().toString()
    private val archive="2026-11-28/2026-11-28_12-00-00-123_"+id.take(8)+".zip"
    private fun reports():MutableMap<String,ByteArray>{
        val files=ReportIntegrity.names.associateWith{("content "+it).toByteArray()}.toMutableMap()
        val checks=JSONObject();files.forEach{(name,bytes)->checks.put(name,sha256(bytes))}
        files["Sync_Status.json"]=JSONObject().put("schema",1).put("state","snapshot").put("generation_id",id)
            .put("history_epoch","test").put("sha256",checks).put("include_system",false).put("include_permissions",false).toString().toByteArray()
        return files
    }
    private fun withZip(files:Map<String,ByteArray>,action:(File)->Unit){
        val f=File.createTempFile("integrity-test",".zip")
        try{f.writeBytes(Reports.zip(files));action(f)}finally{f.delete()}
    }
    private fun rejected(action:()->Unit){try{action();fail("Expected corrupt report")}catch(_:CorruptReport){}}
    @Test fun validatesCompleteArchiveAndIdentity(){
        withZip(reports()){f->
            val r=ReportIntegrity.validate(f,id)
            assertEquals(DropboxHash.calculate(f),r.archiveHash)
            for(name in ReportIntegrity.names)assertEquals(DropboxHash.calculate(reports().getValue(name)),r.entryHashes.getValue(name))
            rejected{ReportIntegrity.validate(f,UUID.randomUUID().toString())}
            rejected{ReportIntegrity.validate(f,id,"wrong hash")}
        }
    }
    @Test fun readableZipWithAlteredEntryIsRejected(){
        val files=reports();files["Permissions.csv"]="different bytes".toByteArray()
        withZip(files){f->rejected{ReportIntegrity.validate(f,id)}}
    }
    @Test fun missingOrUnexpectedEntryIsRejected(){
        val files=reports();files.remove("Summary.txt");files["unexpected"]="foreign".toByteArray()
        withZip(files){f->rejected{ReportIntegrity.validate(f,id)}}
    }
    @Test fun damagedAndMissingZipAreRejected(){
        withZip(reports()){f->f.writeBytes(byteArrayOf(1,2,3));rejected{ReportIntegrity.validate(f,id)};f.delete();rejected{ReportIntegrity.validate(f,id)}}
    }
    @Test fun restoredMarkerRecognizedAndDeterministic(){
        withZip(reports()){f->
            val snapshot=ReportIntegrity.validate(f,id).status
            val bytes=ReportIntegrity.committed(snapshot,archive,null,true)
            val marker=JSONObject(String(bytes,Charsets.UTF_8))
            assertTrue(ReportIntegrity.markerMatches(snapshot,marker,archive))
            assertArrayEquals(bytes,ReportIntegrity.committed(snapshot,archive,null,true))
            assertFalse(ReportIntegrity.markerMatches(snapshot,marker.put("generation_id",UUID.randomUUID().toString()),archive))
        }
    }
    @Test fun rejectsArchiveTraversalOrDateMismatch(){
        assertTrue(ReportIntegrity.archivePath(archive))
        assertFalse(ReportIntegrity.archivePath("../"+archive))
        assertFalse(ReportIntegrity.archivePath(archive.replaceFirst("2026-11-28","2026-11-27")))
        assertFalse(ReportIntegrity.archivePath("2026-11-28/foreign.zip"))
    }
    @Test fun restrictedPolicyFailsClosedForLegacyOrWiderSnapshots(){
        val restricted=ReportPolicy(false,false)
        assertFalse(restricted.allows(JSONObject()))
        assertFalse(restricted.allows(JSONObject().put("include_system",true).put("include_permissions",false)))
        assertFalse(restricted.allows(JSONObject().put("include_system",false).put("include_permissions",JSONObject.NULL)))
        assertTrue(restricted.allows(JSONObject().put("include_system",false).put("include_permissions",false)))
        assertTrue(ReportPolicy(true,true).allows(JSONObject()))
    }
    @Test fun remoteWriteRulesFailClosedAndAllowIdempotentRetry(){
        assertTrue(RemoteWritePolicy.mayWrite("target","old","target",false))
        assertTrue(RemoteWritePolicy.mayWrite("old","old","target",false))
        assertTrue(RemoteWritePolicy.mayWrite(null,null,"target",true))
        assertFalse(RemoteWritePolicy.mayWrite("foreign","old","target",false))
        assertFalse(RemoteWritePolicy.mayWrite(null,"old","target",false))
        assertFalse(RemoteWritePolicy.mayWrite("old","old","target",true))
        assertTrue(RemoteWritePolicy.restoreAllowed(null,"old","target"))
        assertTrue(RemoteWritePolicy.restoreAllowed("target",null,"target"))
        assertFalse(RemoteWritePolicy.restoreAllowed("foreign",null,"target"))
    }
    @Test fun missedDatesAndRollback(){
        assertEquals(listOf(NightGap("2026-11-26","2026-11-27")),NightlyGaps.between("2026-11-25","2026-11-28",false))
        assertEquals(listOf(NightGap("2026-11-25","2026-11-27")),NightlyGaps.between("2026-11-25","2026-11-28",true))
        assertTrue(NightlyGaps.between("2026-11-28","2026-11-27",false).isEmpty())
        assertTrue(NightlyGaps.between("2026-11-28","2026-11-29",false).isEmpty())
    }
}
