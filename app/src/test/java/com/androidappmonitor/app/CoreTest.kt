package com.androidappmonitor.app

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.security.MessageDigest

class CoreTest {
    private fun app(version:Int=1, install:Long=10, enabled:Boolean=true)=JSONObject()
        .put("package","example.app").put("label","Example").put("version_code",version)
        .put("first_install_ms",install).put("enabled",enabled).put("permissions",JSONObject().put("example.permission",true))
    @Test fun baselineIsNotInstallation(){assertTrue(Diff.changes(emptyMap(),mapOf("example.app" to app()),false,emptySet()).isEmpty())}
    @Test fun unchangedHasNoEvents(){assertTrue(Diff.changes(mapOf("example.app" to app()),mapOf("example.app" to app()),true,emptySet()).isEmpty())}
    @Test fun detectsInstallRemoveAndReinstall(){
        val current=mapOf("example.app" to app())
        assertEquals("installed",Diff.changes(emptyMap(),current,true,emptySet()).single().kind)
        assertEquals("removed",Diff.changes(current,emptyMap(),true,emptySet()).single().kind)
        assertEquals("reinstalled",Diff.changes(emptyMap(),current,true,setOf("example.app")).single().kind)
    }
    @Test fun detectsUpdateAndState(){
        val changes=Diff.changes(mapOf("example.app" to app()),mapOf("example.app" to app(2,10,false)),true,emptySet())
        assertEquals(setOf("updated","enabled"),changes.map{it.kind}.toSet())
    }
    @Test fun changedInstallTimestampIsReinstall(){
        assertEquals("reinstalled",Diff.changes(mapOf("example.app" to app()),mapOf("example.app" to app(2,20)),true,emptySet()).single().kind)
    }
    @Test fun unknownFieldNotFalseChange(){
        val next=app().put("enabled",JSONObject.NULL)
        assertTrue(Diff.changes(mapOf("example.app" to app()),mapOf("example.app" to next),true,emptySet()).isEmpty())
    }
    @Test fun csvEscapesAndNeutralizesFormula(){
        assertEquals("\"a\"\"b,c\"",Csv.cell("a\"b,c"))
        assertEquals("\"'=SUM(1,2)\"",Csv.cell("=SUM(1,2)"))
        assertEquals("\"unknown\"",Csv.cell(JSONObject.NULL))
    }
    @Test fun zipRoundTrip(){
        val input=mapOf("Summary.txt" to "hello".toByteArray(),"Current_Apps.csv" to byteArrayOf(1,2,3))
        val output=Reports.unzip(Reports.zip(input))
        assertEquals(input.keys,output.keys)
        input.forEach{(k,v)->assertArrayEquals(v,output[k])}
    }
    @Test fun dropboxHash(){
        val bytes="hello".toByteArray()
        val inner=MessageDigest.getInstance("SHA-256").digest(bytes)
        assertEquals(sha256(inner),DropboxHash.calculate(bytes))
        assertEquals(sha256(byteArrayOf()),DropboxHash.calculate(byteArrayOf()))
    }
    @Test fun permissionUnknownAndKeyOrderAreNotFalseChanges(){
        val a=JSONObject().put("p",true).put("q",false)
        val b=JSONObject().put("q",false).put("p",JSONObject.NULL)
        assertFalse(Diff.permissionChanged(a,b))
        assertTrue(Diff.permissionChanged(a,JSONObject().put("p",false).put("q",false)))
        assertTrue(Diff.permissionChanged(a,JSONObject().put("p",true)))
    }
    @Test fun destinationFolderIdentityMatters(){
        assertNotEquals(OAuth.destinationBinding("account","/Reports","id:one"),OAuth.destinationBinding("account","/Reports","id:two"))
        assertEquals(OAuth.destinationBinding("account","/Reports","id:one"),OAuth.destinationBinding("account","/reports","id:one"))
    }
    @Test fun hashStreamsAcrossBlockBoundary(){
        val data=ByteArray(4*1024*1024+17){(it%251).toByte()}
        val md=MessageDigest.getInstance("SHA-256")
        val first=md.digest(data.copyOfRange(0,4*1024*1024))
        val last=md.digest(data.copyOfRange(4*1024*1024,data.size))
        assertEquals(sha256(first+last),DropboxHash.calculate(java.io.ByteArrayInputStream(data)))
    }
    @Test fun lastKnownSurvivesUnknownIntermediateScan(){
        val a=app().put("permissions",JSONObject().put("p",true))
        val unknown=app().put("permissions",JSONObject().put("p",JSONObject.NULL))
        val next=app().put("permissions",JSONObject().put("p",false))
        val comparison=Diff.lastKnown(a,unknown)
        assertTrue(Diff.permissionChanged(comparison.optJSONObject("permissions"),next.optJSONObject("permissions")))
        assertTrue(unknown.getJSONObject("permissions").isNull("p"))
    }
    @Test fun lastKnownDoesNotCarryAcrossReinstall(){
        val prior=app(1,10).put("installer","known")
        val next=app(1,20).put("installer",JSONObject.NULL)
        assertTrue(Diff.lastKnown(prior,next).isNull("installer"))
    }
    @Test fun permissionRequestRemovalIsNotCarriedForward(){
        val prior=app().put("permissions",JSONObject().put("p",true).put("q",true))
        val next=app().put("permissions",JSONObject().put("p",JSONObject.NULL))
        val result=Diff.lastKnown(prior,next).getJSONObject("permissions")
        assertTrue(result.getBoolean("p"));assertFalse(result.has("q"))
    }
    @Test fun pathValidation(){
        assertTrue(OAuth.validPath("/Reports/Phone"))
        assertFalse(OAuth.validPath("https://www.dropbox.com/shared"))
        assertFalse(OAuth.validPath("/Reports/../Phone"))
        assertFalse(OAuth.validPath("/Reports/"))
    }
}
