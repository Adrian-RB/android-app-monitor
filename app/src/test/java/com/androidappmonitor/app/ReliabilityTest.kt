package com.androidappmonitor.app

import java.time.Instant
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ReliabilityTest {
    private val now=Instant.parse("2026-12-08T12:00:00Z")
    @Test fun overdueThresholdAndClockRollback(){
        assertFalse(Reliability.due(now.minusSeconds(4499).toString(),now,Reliability.OVERDUE_SECONDS))
        assertTrue(Reliability.due(now.minusSeconds(4500).toString(),now,Reliability.OVERDUE_SECONDS))
        assertTrue(Reliability.due(now.plusSeconds(1).toString(),now,Reliability.OVERDUE_SECONDS))
        assertTrue(Reliability.due("",now,Reliability.OVERDUE_SECONDS))
        assertTrue(Reliability.due("invalid",now,Reliability.OVERDUE_SECONDS))
    }
    @Test fun heartbeatDoesNotAccumulateWhilePending(){
        val old=now.minusSeconds(21600).toString()
        assertTrue(Reliability.heartbeatDue(old,now,0))
        assertFalse(Reliability.heartbeatDue(old,now,1))
        assertFalse(Reliability.heartbeatDue(now.minusSeconds(21599).toString(),now,0))
        assertTrue(Reliability.heartbeatDue("",now,0))
    }
    @Test fun diagnosticTargetsAndGaps(){
        assertEquals(now.plusSeconds(3600).toString(),Reliability.next(now.toString(),3600))
        assertEquals("",Reliability.next("",3600))
        assertNull(Reliability.largestGapSeconds(listOf(now)))
        assertEquals(7200L,Reliability.largestGapSeconds(listOf(now,now.minusSeconds(7200),now.plusSeconds(3600)))!!)
    }
    private fun app(v:Int,t:Long)=JSONObject().put("package","example").put("version_code",v)
        .put("version_name",v.toString()).put("first_install_ms",1L).put("last_update_ms",t)
    @Test fun timestampOnlyIsMetadataNotVersionUpdate(){
        val events=Diff.changes(mapOf("example" to app(1,10)),mapOf("example" to app(1,20)),true,emptySet())
        assertEquals(listOf("metadata"),events.map{it.kind})
    }
    @Test fun versionChangeRemainsUpdate(){
        val events=Diff.changes(mapOf("example" to app(1,10)),mapOf("example" to app(2,20)),true,emptySet())
        assertEquals(listOf("updated"),events.map{it.kind})
    }
}
