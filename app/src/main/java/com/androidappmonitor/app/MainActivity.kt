package com.androidappmonitor.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

class MainActivity:ComponentActivity() {
    override fun onCreate(savedInstanceState:Bundle?) {
        super.onCreate(savedInstanceState)
        val s=SettingsStore(this)
        if(s.active() && Vault(this).connected()){
            Jobs.start(this)
            if(s.launchScan) Jobs.scan(this)
        }
        setContent { MaterialTheme(colorScheme=if(isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) { Monitor() } }
    }
    private fun localTime(raw:String):String=if(raw.isBlank()) "Not yet" else runCatching {
        DateTimeFormatter.ofPattern("MMM d, yyyy h:mm a z").withZone(ZoneId.systemDefault()).format(Instant.parse(raw))
    }.getOrDefault("Unknown")
    @Composable private fun Monitor() {
        val settings=remember { SettingsStore(this) }
        val db=remember { Store.get(this) }
        val scope=rememberCoroutineScope()
        var view by remember { mutableStateOf(ViewState(emptyList(),emptyList(),0,"","","",false)) }
        var consent by remember { mutableStateOf(settings.consent) }
        var active by remember { mutableStateOf(settings.active()) }
        var connected by remember { mutableStateOf(Vault(this).connected()) }
        var hasCredentials by remember { mutableStateOf(Vault(this).hasCredentials()) }
        var policy by remember { mutableStateOf(db.reportPolicy()) }
        var desiredPolicy by remember { mutableStateOf<ReportPolicy?>(null) }
        var restorePath by remember { mutableStateOf("") }
        var authRequired by remember { mutableStateOf(false) }
        var scanning by remember { mutableStateOf(false) }
        var uploading by remember { mutableStateOf(false) }
        var online by remember { mutableStateOf(false) }
        var page by remember { mutableStateOf("Home") }
        var message by remember { mutableStateOf("") }
        var busy by remember { mutableStateOf(false) }
        var confirm by remember { mutableStateOf("") }
        var selected by remember { mutableStateOf<JSONObject?>(null) }
        var exportBytes by remember { mutableStateOf<ByteArray?>(null) }
        var exportFile by remember { mutableStateOf<java.io.File?>(null) }
        val export=rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            val bytes=exportBytes;exportBytes=null
            val file=exportFile;exportFile=null
            if(uri!=null && (bytes!=null || file!=null))scope.launch{
                message=withContext(Dispatchers.IO){runCatching{
                    contentResolver.openOutputStream(uri,"w")?.use{out->
                        if(file!=null)file.inputStream().use{it.copyTo(out)}else out.write(requireNotNull(bytes))
                    }?:error("No output")
                    "Export saved"
                }.getOrDefault("Export failed")}
                file?.delete()
            }else file?.delete()
        }
        suspend fun refresh() {
            view=withContext(Dispatchers.IO){db.view()}
            connected=withContext(Dispatchers.IO){Vault(this@MainActivity).connected()}
            hasCredentials=withContext(Dispatchers.IO){Vault(this@MainActivity).hasCredentials()}
            policy=withContext(Dispatchers.IO){db.reportPolicy()}
            authRequired=withContext(Dispatchers.IO){db.authRequired()}
            scanning=Jobs.scanning
            uploading=Jobs.uploading
            online=Jobs.networkAllowed(this@MainActivity)
            active=settings.active()
        }
        LaunchedEffect(Unit) {
            while(true) {
                try { refresh() } catch(e:kotlinx.coroutines.CancellationException){throw e} catch(_:Exception){message="Local data could not be read"}
                delay(2000)
            }
        }
        fun scan(){Jobs.scan(this,true);message="Scan and sync requested"}
        fun resume(){
            if(consent && connected && !authRequired) {
                settings.enabled=true;active=true
                Jobs.start(this);Jobs.scan(this,true);message="Monitoring enabled"
            }
        }
        fun pause(){Jobs.pause(this);active=false;message="Monitoring paused. An in-flight network request may finish."}
        if(confirm.isNotEmpty()){
            AlertDialog(onDismissRequest={confirm=""},title={Text(confirm)},text={
                Text(when(confirm) {
                    "Disconnect Dropbox?"->"Monitoring pauses. Local history is retained. Already uploaded reports remain in Dropbox."
                    "Clear local history?"->"This removes local change history only. Uploaded archives are not erased. Pending uploads must be resolved first."
                    "Export inventory?"->"This file contains installed application names. Save it only to a trusted location."
                    "Export full reports?"->"This archive contains installed applications, change history and permission information. Save it only to a trusted location."
                    "Verify existing reports?"->"Only a complete, checksum-verified previously committed report set will be adopted. If verification fails, use Restore Latest from archive. Existing archives will not be changed."
                    "Rebuild invalid report?"->"A missing, corrupt or policy-incompatible local archive will be superseded by a new snapshot of retained inventory and history. The exact old snapshot may not be recoverable. Existing remote archives will not be removed."
                    "Restore Latest from archive?"->"Restore the selected recognized archive to Latest, not to history. Only missing files, previously recognized files or identical files may be written. Unknown files must be moved manually. No remote archive is deleted. A failed restore may leave Latest incomplete; retry after fixing the conflict."
                    "Change report inclusion?"->"Monitoring will pause and wait for in-flight requests. Previously frozen queued snapshots will be superseded by a revised report with the new preferences; local observations remain. Previously uploaded archives are not changed or erased. Monitoring resumes if it was enabled."
                    else->"Monitoring will stop. You may enable it again at any time."
                })
            },confirmButton={TextButton(onClick={
                val action=confirm;confirm=""
                when(action){
                    "Disconnect Dropbox?"->{pause();busy=true;scope.launch{
                        val result=withContext(Dispatchers.IO){Jobs.uploads.withLock{runCatching{OAuth.disconnect(this@MainActivity)}}}
                        busy=false;refresh();message=when{hasCredentials->"Local credential removal failed; retry Disconnect.";result.getOrDefault(false)->"Dropbox disconnected";else->"Local credentials removed. Revoke any remaining authorization in Dropbox account settings."}
                    }}
                    "Clear local history?"->{pause();scope.launch{
                        message=withContext(Dispatchers.IO){runCatching{db.clearHistory();"Local history cleared; resume to generate a new report"}.getOrDefault("Cannot clear history with pending uploads")}
                        refresh()
                    }}
                    "Export inventory?"->scope.launch {
                        val bytes=withContext(Dispatchers.IO){
                            val v=db.view()
                            Csv.table(Reports.columns,v.apps.map { a->Reports.columns.map { k->if(k=="source") sourceLabel(a.optString("installer")) else a.opt(k) } })
                        }
                        exportBytes=bytes;export.launch("Current_Apps.csv")
                    }
                    "Export full reports?"->scope.launch {
                        busy=true
                        val result=withContext(Dispatchers.IO){runCatching{
                            val file=java.io.File.createTempFile("monitor-export-",".zip",cacheDir)
                            try{db.exportReports(file);file}catch(e:Exception){file.delete();throw e}
                        }}
                        busy=false
                        if(result.isSuccess){exportFile=result.getOrThrow();export.launch("Reports_"+java.time.Instant.now().toString().replace(':','-')+".zip")}
                        else message="Report export failed"
                    }
                    "Verify existing reports?"->{busy=true;scope.launch{
                        val result=withContext(Dispatchers.IO){Jobs.uploads.withLock{runCatching{OAuth.adoptLatest(this@MainActivity)}}}
                        busy=false;refresh();message=if(result.isSuccess)"Verified Latest adopted. Resume monitoring when ready." else "Verification failed. Use Restore Latest from archive or check Dropbox access. No remote files were changed."
                    }}
                    "Rebuild invalid report?"->{busy=true;scope.launch{
                        val result=withContext(Dispatchers.IO){Jobs.uploads.withLock{runCatching{check(!settings.active());db.rebuildMissingHead()}}}
                        busy=false;refresh();message=if(result.getOrDefault(false))"Invalid snapshot superseded; history preserved. Resume monitoring." else "No invalid head snapshot found or recovery failed."
                    }}
                    "Restore Latest from archive?"->{val archive=restorePath.trim().removePrefix("Archive/");busy=true;scope.launch{
                        val result=withContext(Dispatchers.IO){Jobs.uploads.withLock{runCatching{OAuth.restoreLatest(this@MainActivity,archive)}}}
                        busy=false;refresh();message=if(result.isSuccess)"Latest restored and verified. Resume when ready." else "Restore incomplete or refused. Check the archive path, current report preferences and Dropbox access; move unrecognized conflicting Latest files manually, then retry. Archives were not deleted."
                    }}
                    "Change report inclusion?"->{val next=desiredPolicy;desiredPolicy=null;if(next!=null){val wasActive=settings.active();pause();busy=true;scope.launch{
                        val result=withContext(Dispatchers.IO){Jobs.scans.withLock{Jobs.uploads.withLock{runCatching{check(!settings.active());db.changePolicy(next)}}}}
                        busy=false;refresh()
                        if(result.isSuccess){if(wasActive)resume();message="Report preferences saved. Revised report pending; old local history retained."}else message="Could not change report preferences. Monitoring remains paused."
                    }}}
                    else->pause()
                }
            }){Text("Confirm")}},dismissButton={TextButton(onClick={confirm=""}){Text("Cancel")}})
        }
        selected?.let { a ->
            AlertDialog(onDismissRequest={selected=null},title={Text(a.optString("label"))},text={
                Column(Modifier.heightIn(max=440.dp).verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(8.dp)){
                    val pkg=a.optString("package")
                    Text(pkg)
                    Text("Version: "+a.optString("version_name","Unknown"))
                    Text("Installed: "+localTime(runCatching{Instant.ofEpochMilli(a.getLong("first_install_ms")).toString()}.getOrDefault("")))
                    Text("Updated: "+localTime(runCatching{Instant.ofEpochMilli(a.getLong("last_update_ms")).toString()}.getOrDefault("")))
                    Text("Source: "+sourceLabel(a.optString("installer")))
                    Text("Enabled: "+a.optString("enabled"))
                    Text("Type: "+if(a.optBoolean("system")) "System" else "User")
                    Text("Permissions",style=MaterialTheme.typography.titleMedium)
                    a.optJSONObject("permissions")?.let { p->for(k in p.keys().asSequence().sorted()) Text(k+": "+p.optString(k,"unknown")) }
                    Text("History",style=MaterialTheme.typography.titleMedium)
                    view.events.filter{it.optString("package")==pkg}.asReversed().forEach{Text(it.optString("kind")+" · "+localTime(it.optString("observed_at")))}
                }
            },confirmButton={TextButton(onClick={
                runCatching{startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:"+a.optString("package"))))}
                selected=null
            }){Text("Android app info")}},dismissButton={TextButton(onClick={selected=null}){Text("Close")}})
        }
        Scaffold(bottomBar={
            NavigationBar {
                listOf("Home","Apps","History","Settings").forEach{tab->
                    NavigationBarItem(selected=page==tab,onClick={page=tab},icon={Text(when(tab){"Home"->"⌂";"Apps"->"▦";"History"->"◷";else->"⚙"})},label={Text(tab)})
                }
            }
        }){padding->
            Column(Modifier.fillMaxSize().padding(padding).padding(horizontal=16.dp)){
                Text("Android App Monitor",style=MaterialTheme.typography.headlineSmall,modifier=Modifier.padding(vertical=12.dp))
                if(message.isNotBlank()) {
                    Surface(color=MaterialTheme.colorScheme.secondaryContainer,shape=MaterialTheme.shapes.medium){
                        Row(Modifier.fillMaxWidth().padding(8.dp),verticalAlignment=Alignment.CenterVertically){
                            Text(message,Modifier.weight(1f));TextButton(onClick={message=""}){Text("Dismiss")}
                        }
                    }
                }
                when(page){
                    "Home"->Column(Modifier.weight(1f).verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(12.dp)){
                        val stale=runCatching{Instant.parse(view.scan).isBefore(Instant.now().minusSeconds(7200))}.getOrDefault(true)
                        val status=when{!consent->"Setup required";!connected->"Dropbox not connected";authRequired->"Dropbox authorization required";!active->"Monitoring paused";scanning->"Scanning";uploading->"Synchronizing";!online && view.pending>0->"Offline / network restricted";view.error.isNotBlank()->"Attention required";view.pending>0->"Upload pending";stale->"Waiting for scan / delayed";else->"Monitoring active"}
                        Card(Modifier.fillMaxWidth()){Column(Modifier.padding(16.dp)){
                            Text(status,style=MaterialTheme.typography.titleLarge)
                            Text("Hourly checks • Upload on changes • Health report every 6h • Nightly full report")
                        }}
                        if(!consent || !connected || authRequired) Button(onClick={page="Settings"},modifier=Modifier.fillMaxWidth()){Text("Set up monitoring")}
                        Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(8.dp)){
                            Metric("Total",view.apps.size,Modifier.weight(1f))
                            Metric("User apps",view.apps.count{!it.optBoolean("system")},Modifier.weight(1f))
                        }
                        Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(8.dp)){
                            Metric("System apps",view.apps.count{it.optBoolean("system")},Modifier.weight(1f))
                            Metric("New in 24h",view.events.count{e->e.optString("kind") in setOf("installed","reinstalled") && runCatching{Instant.parse(e.optString("observed_at")).isAfter(Instant.now().minusSeconds(86400))}.getOrDefault(false)},Modifier.weight(1f))
                        }
                        Text("Dropbox: "+if(connected) "Connected" else "Not connected")
                        Text("Last successful scan: "+localTime(view.scan))
                        if(active) Text("Next target scan: "+localTime(Reliability.next(view.scan,Reliability.SCAN_SECONDS))+" (approximate)")
                        if(active && (BackgroundHealth.restricted(this@MainActivity)==true || BackgroundHealth.batteryExempt(this@MainActivity)==false)){
                            Text("Android battery restrictions may delay checks.",color=MaterialTheme.colorScheme.error)
                            TextButton(onClick={
                                runCatching { startActivity(android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,android.net.Uri.parse("package:"+packageName))) }
                            }){Text("Open app battery settings")}
                        }
                        Text("Last successful upload: "+localTime(view.upload))
                        if(active) Text("Next routine upload target: "+if(view.pending>0) "Pending reports first" else localTime(Reliability.next(view.reportScan,Reliability.HEARTBEAT_SECONDS))+" (approximate; changes upload sooner)")
                        Text("Pending uploads: "+view.pending)
                        if(view.error.isNotBlank()) Text(view.error,color=MaterialTheme.colorScheme.error)
                        Button(onClick={scan()},enabled=active&&connected&&!busy,modifier=Modifier.fillMaxWidth()){Text("Scan and Sync Now")}
                        if(connected&&consent) OutlinedButton(onClick={if(active)confirm="Pause monitoring?" else resume()},enabled=!busy,modifier=Modifier.fillMaxWidth()){Text(if(active)"Pause monitoring" else "Enable monitoring")}
                    }
                    "Apps"->{
                        var query by remember{mutableStateOf("")}
                        var filter by remember{mutableStateOf("All")}
                        var newest by remember{mutableStateOf(true)}
                        OutlinedTextField(query,{query=it},label={Text("Search applications")},singleLine=true,modifier=Modifier.fillMaxWidth())
                        Row(horizontalArrangement=Arrangement.spacedBy(4.dp)){listOf("All","User","System").forEach{f->FilterChip(selected=filter==f,onClick={filter=f},label={Text(f)})}}
                        TextButton(onClick={newest=!newest}){Text(if(newest)"Newest first" else "Name A–Z")}
                        val list=view.apps.filter{a->(filter=="All" || (filter=="System")==a.optBoolean("system"))&&(a.optString("label").contains(query,true)||a.optString("package").contains(query,true))}
                            .let{if(newest)it.sortedByDescending{a->a.optLong("first_install_ms")}else it.sortedBy{a->a.optString("label").lowercase()}}
                        Text(list.size.toString()+" applications")
                        LazyColumn(Modifier.weight(1f)){
                            items(list,key={it.optString("package")}){a->
                                Row(Modifier.fillMaxWidth().clickable{selected=a}.padding(vertical=10.dp),verticalAlignment=Alignment.CenterVertically){
                                    val pkg=a.optString("package")
                                    val image=remember(pkg,a.optString("version_code")){runCatching{packageManager.getApplicationIcon(pkg).toBitmap(48,48).asImageBitmap()}.getOrNull()}
                                    if(image!=null) Image(image,null,Modifier.size(40.dp)) else Spacer(Modifier.size(40.dp))
                                    Column(Modifier.padding(start=12.dp).weight(1f)){
                                        Text(a.optString("label"),style=MaterialTheme.typography.titleMedium)
                                        Text(pkg,style=MaterialTheme.typography.bodySmall)
                                        Text(sourceLabel(a.optString("installer")),style=MaterialTheme.typography.bodySmall)
                                    }
                                }
                                HorizontalDivider()
                            }
                        }
                    }
                    "History"->{
                        var filter by remember{mutableStateOf("all")}
                        var expanded by remember{mutableStateOf(false)}
                        Box { OutlinedButton(onClick={expanded=true}){Text("Filter: "+filter)}
                            DropdownMenu(expanded=expanded,onDismissRequest={expanded=false}){listOf("all","installed","removed","updated","reinstalled","enabled","permissions","metadata").forEach{f->DropdownMenuItem(text={Text(f)},onClick={filter=f;expanded=false})}} }
                        val events=view.events.asReversed().filter{filter=="all" || it.optString("kind")==filter}
                        if(events.isEmpty()) Text("No recorded changes.")
                        Text("Showing up to 500 recent events. Complete history is in reports.",style=MaterialTheme.typography.bodySmall)
                        LazyColumn(Modifier.weight(1f)){items(events,key={it.optString("event_id")}){e->
                            Column(Modifier.fillMaxWidth().padding(vertical=10.dp)){
                                Text(e.optString("label"),style=MaterialTheme.typography.titleMedium)
                                Text(e.optString("kind")+" · "+localTime(e.optString("observed_at")))
                                Text(e.optString("package"),style=MaterialTheme.typography.bodySmall)
                            };HorizontalDivider()
                        }}
                    }
                    else->Column(Modifier.weight(1f).verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(12.dp)){
                        Text("Setup and privacy",style=MaterialTheme.typography.titleLarge)
                        Text("This app collects installed applications, change history and observable permissions. Reports are sent to the selected Dropbox folder. Anyone with access to a public shared folder may read or change these reports. Use a private folder for sensitive information. Monitoring is voluntary.")
                        if(!consent) Button(onClick={settings.consent=true;consent=true}){Text("I consent to inventory and Dropbox reporting")}
                        else Text("Consent recorded. Monitoring only runs when enabled.")
                        Text("Device folder: "+runCatching{deviceFolder(this@MainActivity)}.getOrDefault("Unavailable"))
                        Text("Dropbox",style=MaterialTheme.typography.titleLarge)
                        if(!connected || authRequired){
                            if(authRequired) Text("Dropbox needs authorization again. Use the original account and folder. Pending reports are retained.",color=MaterialTheme.colorScheme.error)
                            var key by remember{mutableStateOf("")}
                            var path by remember{mutableStateOf("")}
                            var code by remember{mutableStateOf("")}
                            OutlinedTextField(key,{key=it},label={Text("Dropbox developer app key")},singleLine=true,modifier=Modifier.fillMaxWidth())
                            OutlinedTextField(path,{path=it},label={Text("Existing Dropbox folder path")},singleLine=true,modifier=Modifier.fillMaxWidth())
                            Button(enabled=consent&&!busy,onClick={
                                if(active) pause()
                                val result=runCatching{OAuth.start(this@MainActivity,key.trim(),path.trim())}
                                result.onSuccess{uri->runCatching{startActivity(Intent(Intent.ACTION_VIEW,uri))}.onFailure{message="No browser available"}}
                                result.onFailure{message="Check the app key and folder path"}
                            }){Text("Authorize in Dropbox")}
                            Text("After signing in, copy the authorization code from Dropbox and paste it below. No Dropbox password is stored by this app.")
                            OutlinedTextField(code,{code=it},label={Text("Authorization code")},visualTransformation=PasswordVisualTransformation(),singleLine=true,modifier=Modifier.fillMaxWidth())
                            Button(enabled=consent&&code.isNotBlank()&&!busy,onClick={
                                val entered=code;code="";busy=true
                                scope.launch{
                                    val result=withContext(Dispatchers.IO){runCatching{OAuth.finish(this@MainActivity,entered)}}
                                    busy=false;refresh()
                                    message=if(result.isSuccess) "Dropbox write test passed. Enable monitoring when ready." else "Dropbox connection failed. Check app scopes, destination and authorization code."
                                }
                            }){Text(if(busy)"Connecting…" else "Verify and connect")}
                        } else {
                            Text("Connected to: "+runCatching{Vault(this@MainActivity).read("auth")?.optString("path")}.getOrNull().orEmpty())
                        }
                        if(hasCredentials)OutlinedButton(enabled=!busy,onClick={confirm="Disconnect Dropbox?"}){Text("Disconnect Dropbox")}
                        Text("Monitoring",style=MaterialTheme.typography.titleLarge)
                        Text("Hourly scan. Immediate upload on detection. Nightly upload at midnight local time, subject to Android scheduling.")
                        Button(enabled=connected&&consent&&!busy&&!authRequired,onClick={if(active)confirm="Pause monitoring?" else resume()}){Text(if(active)"Pause monitoring" else "Enable monitoring")}
                        var wifi by remember{mutableStateOf(settings.wifi)}
                        var startup by remember{mutableStateOf(settings.launchScan)}
                        Toggle("Wi-Fi / unmetered uploads only",wifi){wifi=it;settings.wifi=it;Jobs.networkChanged(this@MainActivity)}
                        Toggle("Scan on launch",startup){startup=it;settings.launchScan=it}
                        Text("Changing report inclusion requires confirmation and supersedes old queued snapshots. Previously uploaded archives stay in Dropbox.")
                        Toggle("Include system apps in reports",policy.system,!busy){desiredPolicy=policy.copy(system=it);confirm="Change report inclusion?"}
                        Toggle("Include permissions in reports",policy.permissions,!busy){desiredPolicy=policy.copy(permissions=it);confirm="Change report inclusion?"}
                        Text("Maintenance",style=MaterialTheme.typography.titleLarge)
                        Text("For recovery, pause monitoring first. Existing archives are never deleted by recovery.")
                        OutlinedButton(onClick={confirm="Verify existing reports?"},enabled=connected&&!active&&!busy&&!authRequired){Text("Verify existing Dropbox reports")}
                        OutlinedTextField(restorePath,{restorePath=it},enabled=!busy&&!active,label={Text("Archive date/ZIP filename")},modifier=Modifier.fillMaxWidth(),singleLine=true)
                        OutlinedButton(onClick={confirm="Restore Latest from archive?"},enabled=connected&&!active&&!busy&&!authRequired&&ReportIntegrity.archivePath(restorePath.trim().removePrefix("Archive/"))){Text("Restore Latest from archive")}
                        OutlinedButton(onClick={confirm="Rebuild invalid report?"},enabled=!active&&!busy&&view.pending>0){Text("Rebuild invalid report")}
                        OutlinedButton(onClick={confirm="Export inventory?"},enabled=view.baseline){Text("Export current inventory")}
                        OutlinedButton(onClick={confirm="Export full reports?"},enabled=view.baseline&&!busy){Text("Export full reports ZIP")}
                        OutlinedButton(onClick={
                            exportBytes=JSONObject().put("build",BuildConfig.VERSION_NAME).put("consent",consent).put("enabled",active).put("connected",connected).put("pending_count",view.pending).put("last_scan",view.scan).put("last_upload",view.upload).put("error",view.error).toString(2).toByteArray()
                            export.launch("Monitor_Diagnostics.json")
                        }){Text("Export redacted diagnostics")}
                        OutlinedButton(onClick={confirm="Clear local history?"},enabled=!busy){Text("Clear local history")}
                        Text("Version "+BuildConfig.VERSION_NAME)
                    }
                }
            }
        }
    }
    @Composable private fun Metric(label:String,value:Int,modifier:Modifier){
        Card(modifier){Column(Modifier.padding(12.dp)){Text(value.toString(),style=MaterialTheme.typography.headlineMedium);Text(label)}}
    }
    @Composable private fun Toggle(label:String,value:Boolean,enabled:Boolean=true,onChange:(Boolean)->Unit){
        Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically){Text(label,Modifier.weight(1f));Switch(checked=value,onCheckedChange=onChange,enabled=enabled)}
    }
}
