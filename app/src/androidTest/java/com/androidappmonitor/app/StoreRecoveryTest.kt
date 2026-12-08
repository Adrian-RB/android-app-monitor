package com.androidappmonitor.app

import android.content.Context
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class StoreRecoveryTest {
    private val context:Context get()=InstrumentationRegistry.getInstrumentation().targetContext
    private fun app(pkg:String)=JSONObject().put("package",pkg).put("label",pkg).put("system",false)
        .put("first_install_ms",1L).put("version_code",1).put("permissions",JSONObject().put("p",true))
    private fun isolated(action:(Store,()->Unit,()->Unit)->Unit){
        val name="test-"+UUID.randomUUID()+".db"
        var fail=false
        val db=Store(context,name){if(fail)throw IOException("Injected report write failure")}
        try{db.changePolicy(ReportPolicy(true,true));action(db,{fail=true},{fail=false})}
        finally{db.close();context.deleteDatabase(name);File(context.noBackupFilesDir,"report-spool-"+name).deleteRecursively()}
    }
    private fun scan(db:Store,packages:List<String>,day:String){
        val policy=db.reportPolicy()
        db.scan(packages.associateWith{app(it)},false,day,policy.system,policy.permissions,""){true}
    }
    @Test fun observationSurvivesFailedMaterializationAndHealthyHeadRemains(){
        isolated{db,fail,repair->
            scan(db,listOf("a"),"2026-11-25")
            val original=requireNotNull(db.next())
            fail()
            scan(db,listOf("a","b"),"2026-11-26")
            assertEquals("installed",db.view().events.single().getString("kind"))
            assertEquals(original.id,db.next()?.id)
            assertEquals(2,db.pendingCount())
            db.complete(original) // simulate verified successful upload
            assertEquals(1,db.pendingCount())
            repair()
            db.materialize(true,true){true}
            val report=requireNotNull(db.next())
            assertEquals(1,db.pendingCount())
            ReportIntegrity.validate(report.file,report.id,report.digest)
        }
    }
    @Test fun corruptHeadCanBeSupersededWithoutLosingHistory(){
        isolated{db,_,_->
            scan(db,listOf("a"),"2026-11-25")
            scan(db,listOf("a","b"),"2026-11-26")
            val p=requireNotNull(db.next());p.file.writeBytes(byteArrayOf(1,2,3))
            assertTrue(db.rebuildMissingHead())
            assertEquals("installed",db.view().events.single().getString("kind"))
            assertNotEquals(p.id,db.next()?.id)
            db.materialize(true,true){true}
            assertTrue(db.pendingCount()>=1)
        }
    }
    @Test fun policyChangeSupersedesPendingAndQueuesRestrictedSnapshot(){
        isolated{db,_,_->
            scan(db,listOf("a"),"2026-11-25")
            scan(db,listOf("a","b"),"2026-11-26")
            db.changePolicy(ReportPolicy(false,false))
            assertNull(db.next())
            assertEquals(1,db.pendingCount())
            assertEquals(1,db.view().events.size)
            db.materialize(false,false){true}
            val next=requireNotNull(db.next())
            assertTrue(ReportPolicy(false,false).allows(ReportIntegrity.validate(next.file,next.id,next.digest).status))
        }
    }
    @Test fun nightlyGapIsInNextManifestAndNoDuplicateOnRollback(){
        isolated{db,_,_->
            scan(db,listOf("a"),"2026-11-25")
            db.complete(requireNotNull(db.next()))
            scan(db,listOf("a"),"2026-11-28")
            val p=requireNotNull(db.next())
            val gap=ReportIntegrity.validate(p.file,p.id,p.digest).status.getJSONArray("nightly_gaps").getJSONObject(0)
            assertEquals("2026-11-26",gap.getString("first_day"))
            assertEquals("2026-11-27",gap.getString("last_day"))
            db.complete(p)
            scan(db,listOf("a"),"2026-11-25")
            assertEquals(0,db.pendingCount())
        }
    }
    @Test fun unchangedScansAndHeartbeatRespectPendingQueue(){
        isolated{db,_,_->
            scan(db,listOf("a"),"2026-12-08")
            val original=requireNotNull(db.next())
            db.writableDatabase.execSQL("UPDATE meta SET v=? WHERE k='last_report_scan'",arrayOf("2026-01-01T00:00:00Z"))
            scan(db,listOf("a"),"2026-12-08")
            assertEquals(1,db.pendingCount()) // do not queue a heartbeat behind an existing report
            db.complete(original)
            db.recordScanAttempt()
            db.recordReconcile()
            scan(db,listOf("a"),"2026-12-08")
            val heartbeat=requireNotNull(db.next())
            val status=ReportIntegrity.validate(heartbeat.file,heartbeat.id,heartbeat.digest).status
            val health=status.getJSONObject("health")
            assertTrue(health.getInt("scan_successes_24h")>=3)
            assertTrue(health.getString("last_scan_attempt").isNotBlank())
            assertTrue(health.getString("last_reconcile").isNotBlank())
            assertEquals(0,db.view().events.size)
            db.complete(heartbeat)
            scan(db,listOf("a"),"2026-12-08")
            assertEquals(0,db.pendingCount())
        }
    }

}
