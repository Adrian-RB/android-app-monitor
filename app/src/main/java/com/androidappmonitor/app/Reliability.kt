package com.androidappmonitor.app

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import android.os.PowerManager
import java.time.Duration
import java.time.Instant

/** Targets, not guarantees: WorkManager may execute later. */
object Reliability {
    const val SCAN_SECONDS=3600L
    const val OVERDUE_SECONDS=4500L
    const val HEARTBEAT_SECONDS=21600L
    fun due(last:String,now:Instant,seconds:Long):Boolean {
        val previous=runCatching { Instant.parse(last) }.getOrNull() ?: return true
        // Recover if the device clock moved backwards.
        return previous>now || Duration.between(previous,now).seconds>=seconds
    }
    fun next(last:String,seconds:Long):String =
        runCatching { Instant.parse(last).plusSeconds(seconds).toString() }.getOrDefault("")
    fun heartbeatDue(last:String,now:Instant,pending:Int):Boolean =
        pending==0 && due(last,now,HEARTBEAT_SECONDS)
    fun largestGapSeconds(successes:List<Instant>):Long? =
        successes.sorted().zipWithNext { a,b -> Duration.between(a,b).seconds }.maxOrNull()
}

object BackgroundHealth {
    fun batteryExempt(c:Context):Boolean? = runCatching {
        (c.getSystemService(Context.POWER_SERVICE) as PowerManager).isIgnoringBatteryOptimizations(c.packageName)
    }.getOrNull()
    fun restricted(c:Context):Boolean? = if(Build.VERSION.SDK_INT>=28)runCatching {
        (c.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager).isBackgroundRestricted
    }.getOrNull() else null
}
