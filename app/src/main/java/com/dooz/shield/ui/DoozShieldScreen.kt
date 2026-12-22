package com.dooz.shield.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.dooz.shield.R
import com.dooz.shield.common.AppOrigin
import com.dooz.shield.common.AppRiskItem
import com.dooz.shield.common.ExternalBehaviorStatus
import com.dooz.shield.common.ExternalSandboxAnalysis
import com.dooz.shield.common.PermissionAssessment
import com.dooz.shield.common.PermissionReview
import com.dooz.shield.common.SecurityScanResult
import com.dooz.shield.common.ScanKind
import com.dooz.shield.common.ScanSource
import com.dooz.shield.common.ServerBrainAnalysis
import com.dooz.shield.common.Verdict
import com.dooz.shield.security.AppCategory
import com.dooz.shield.security.ExternalAnalysisPolicy
import com.dooz.shield.security.ExternalErrorPolicy
import com.dooz.shield.security.PermissionReviewPolicy
import com.dooz.shield.security.ShieldBrainThreat
import com.dooz.shield.security.ShieldUpdateSnapshot
import java.util.Locale

private enum class ShieldTab {
    HOME,
    SCAN,
    APPS,
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DoozShieldScreen(viewModel: ShieldViewModel) {
    val results by viewModel.results.collectAsState()
    val appScan by viewModel.appScan.collectAsState()
    val busy by viewModel.busy.collectAsState()
    val error by viewModel.error.collectAsState()
    val update by viewModel.update.collectAsState()
    val threats by viewModel.threats.collectAsState()
    val context = LocalContext.current
    var selectedTab by remember { mutableStateOf(ShieldTab.HOME) }
    var link by rememberSaveable { mutableStateOf("") }
    var networkConsent by rememberSaveable { mutableStateOf(false) }
    var apiKey by remember { mutableStateOf("") }
    var externalConsent by rememberSaveable { mutableStateOf(false) }
    var externalApk by remember { mutableStateOf(false) }
    var serverBaseUrl by rememberSaveable { mutableStateOf("") }
    var serverApiKey by remember { mutableStateOf("") }
    var serverConsent by rememberSaveable { mutableStateOf(false) }
    var serverProbeConsent by rememberSaveable { mutableStateOf(false) }
    var serverApk by remember { mutableStateOf(false) }
    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
        onResult = { uri ->
            if (uri != null) {
                when {
                    serverApk -> {
                        viewModel.scanApkServer(uri, serverBaseUrl, serverApiKey)
                        serverApiKey = ""
                        serverConsent = false
                        serverProbeConsent = false
                    }
                    externalApk -> {
                        viewModel.scanApkExternal(uri, apiKey, externalConsent)
                        apiKey = ""
                        externalConsent = false
                    }
                    else -> viewModel.scanApk(uri)
                }
            }
            externalApk = false
            serverApk = false
        },
    )

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            stringResource(R.string.app_name),
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            stringResource(R.string.app_tagline),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    Icon(
                        painter = painterResource(R.drawable.ic_shield),
                        contentDescription = stringResource(R.string.shield_icon_description),
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(end = 8.dp).size(28.dp),
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == ShieldTab.HOME,
                    onClick = { selectedTab = ShieldTab.HOME },
                    icon = {
                        Icon(painterResource(R.drawable.ic_shield), contentDescription = null)
                    },
                    label = { Text(stringResource(R.string.tab_home)) },
                )
                NavigationBarItem(
                    selected = selectedTab == ShieldTab.SCAN,
                    onClick = { selectedTab = ShieldTab.SCAN },
                    icon = {
                        Icon(painterResource(R.drawable.ic_privacy), contentDescription = null)
                    },
                    label = { Text(stringResource(R.string.tab_scan)) },
                )
                NavigationBarItem(
                    selected = selectedTab == ShieldTab.APPS,
                    onClick = { selectedTab = ShieldTab.APPS },
                    icon = {
                        Icon(painterResource(R.drawable.ic_battery), contentDescription = null)
                    },
                    label = { Text(stringResource(R.string.tab_apps)) },
                )
            }
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { innerPadding ->
        when (selectedTab) {
            ShieldTab.HOME -> HomeContent(
                modifier = Modifier.fillMaxSize().padding(innerPadding),
                update = update,
                threats = threats,
                serverBaseUrl = serverBaseUrl,
                onOpenScan = { selectedTab = ShieldTab.SCAN },
                onOpenApps = { selectedTab = ShieldTab.APPS },
                onDownload = { url ->
                    runCatching {
                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                    }
                },
                onDismissUpdate = viewModel::dismissUpdate,
                onRefreshUpdates = { baseUrl ->
                    viewModel.configureServer(baseUrl)
                    viewModel.refreshServerMetadata(baseUrl)
                },
                onRefreshThreats = { baseUrl ->
                    viewModel.configureServer(baseUrl)
                    viewModel.refreshThreats(baseUrl)
                },
            )
            ShieldTab.SCAN -> ScanContent(
                modifier = Modifier.fillMaxSize().padding(innerPadding),
                link = link,
                networkConsent = networkConsent,
                results = results,
                busy = busy,
                error = error,
                onLinkChange = { link = it },
                onNetworkConsentChange = { networkConsent = it },
                onCheckLink = { viewModel.checkLink(link, networkConsent) },
                onChooseApk = {
                    externalApk = false
                    serverApk = false
                    apkPicker.launch(
                        arrayOf(
                            "application/vnd.android.package-archive",
                            "application/octet-stream",
                        ),
                    )
                },
                apiKey = apiKey,
                externalConsent = externalConsent,
                onApiKeyChange = { apiKey = it },
                onExternalConsentChange = { externalConsent = it },
                onCheckLinkExternal = {
                    viewModel.checkLinkExternal(link, apiKey, externalConsent)
                    apiKey = ""
                    externalConsent = false
                },
                onChooseApkExternal = {
                    externalApk = true
                    serverApk = false
                    apkPicker.launch(
                        arrayOf(
                            "application/vnd.android.package-archive",
                            "application/octet-stream",
                        ),
                    )
                },
                serverBaseUrl = serverBaseUrl,
                serverApiKey = serverApiKey,
                serverConsent = serverConsent,
                serverProbeConsent = serverProbeConsent,
                onServerBaseUrlChange = {
                    serverBaseUrl = it
                    viewModel.configureServer(it)
                },
                onServerApiKeyChange = { serverApiKey = it },
                onServerConsentChange = { serverConsent = it },
                onServerProbeConsentChange = { serverProbeConsent = it },
                onCheckLinkServer = {
                    viewModel.checkLinkServer(
                        link,
                        serverBaseUrl,
                        serverApiKey,
                        serverProbeConsent,
                        serverConsent,
                    )
                    serverApiKey = ""
                    serverConsent = false
                    serverProbeConsent = false
                },
                onChooseApkServer = {
                    serverApk = true
                    externalApk = false
                    apkPicker.launch(
                        arrayOf(
                            "application/vnd.android.package-archive",
                            "application/octet-stream",
                        ),
                    )
                },
            )
            ShieldTab.APPS -> AppsContent(
                modifier = Modifier.fillMaxSize().padding(innerPadding),
                appScan = appScan,
                busy = busy,
                onScan = viewModel::refreshAppRisks,
                onOpenSettings = viewModel::openAppSettings,
            )
        }
    }
}

@Composable
private fun HomeContent(
    modifier: Modifier,
    update: ShieldUpdateSnapshot,
    threats: List<ShieldBrainThreat>,
    serverBaseUrl: String,
    onOpenScan: () -> Unit,
    onOpenApps: () -> Unit,
    onDownload: (String) -> Unit,
    onDismissUpdate: () -> Unit,
    onRefreshUpdates: (String) -> Unit,
    onRefreshThreats: (String) -> Unit,
) {
    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item { HeroCard() }
        item {
            UpdateCard(
                update = update,
                onDownload = onDownload,
                onDismiss = onDismissUpdate,
                canRefresh = serverBaseUrl.isNotBlank(),
                onRefresh = { onRefreshUpdates(serverBaseUrl) },
            )
        }
        item {
            ThreatsCard(
                threats = threats,
                canRefresh = serverBaseUrl.isNotBlank(),
                onRefresh = { onRefreshThreats(serverBaseUrl) },
            )
        }
        item {
            SectionCard(
                title = stringResource(R.string.home_actions_title),
                description = stringResource(R.string.home_actions_description),
            ) {
                Button(onClick = onOpenScan, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.home_scan_action))
                }
                OutlinedButton(onClick = onOpenApps, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.home_apps_action))
                }
            }
        }
        item { LimitationsCard() }
    }
}

@Composable
private fun ScanContent(
    modifier: Modifier,
    link: String,
    networkConsent: Boolean,
    results: List<SecurityScanResult>,
    busy: Boolean,
    error: Boolean,
    onLinkChange: (String) -> Unit,
    onNetworkConsentChange: (Boolean) -> Unit,
    onCheckLink: () -> Unit,
    onChooseApk: () -> Unit,
    apiKey: String,
    externalConsent: Boolean,
    onApiKeyChange: (String) -> Unit,
    onExternalConsentChange: (Boolean) -> Unit,
    onCheckLinkExternal: () -> Unit,
    onChooseApkExternal: () -> Unit,
    serverBaseUrl: String,
    serverApiKey: String,
    serverConsent: Boolean,
    serverProbeConsent: Boolean,
    onServerBaseUrlChange: (String) -> Unit,
    onServerApiKeyChange: (String) -> Unit,
    onServerConsentChange: (Boolean) -> Unit,
    onServerProbeConsentChange: (Boolean) -> Unit,
    onCheckLinkServer: () -> Unit,
    onChooseApkServer: () -> Unit,
) {
    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            SectionCard(
                title = stringResource(R.string.scan_page_title),
                description = stringResource(R.string.scan_page_description),
            )
        }
        if (error) item { ErrorCard() }
        item {
            LinkCard(
                link = link,
                networkConsent = networkConsent,
                busy = busy,
                result = results.firstOrNull {
                    it.kind == ScanKind.LINK && it.externalAnalysis == null && it.serverAnalysis == null
                },
                onLinkChange = onLinkChange,
                onNetworkConsentChange = onNetworkConsentChange,
                onCheck = onCheckLink,
            )
        }
        item {
            ApkCard(
                busy = busy,
                result = results.firstOrNull {
                    it.kind == ScanKind.APK && it.externalAnalysis == null && it.serverAnalysis == null
                },
                onChooseApk = onChooseApk,
            )
        }
        item {
            ExternalScanCard(
                link = link,
                linkResult = results.firstOrNull {
                    it.kind == ScanKind.LINK && it.externalAnalysis != null && it.serverAnalysis == null
                },
                apkResult = results.firstOrNull {
                    it.kind == ScanKind.APK && it.externalAnalysis != null && it.serverAnalysis == null
                },
                apiKey = apiKey,
                externalConsent = externalConsent,
                busy = busy,
                onApiKeyChange = onApiKeyChange,
                onExternalConsentChange = onExternalConsentChange,
                onCheckLinkExternal = onCheckLinkExternal,
                onChooseApkExternal = onChooseApkExternal,
            )
        }
        item {
            ServerBrainCard(
                link = link,
                linkResult = results.firstOrNull {
                    it.kind == ScanKind.LINK && it.serverAnalysis != null
                },
                apkResult = results.firstOrNull {
                    it.kind == ScanKind.APK && it.serverAnalysis != null
                },
                baseUrl = serverBaseUrl,
                apiKey = serverApiKey,
                consent = serverConsent,
                probeConsent = serverProbeConsent,
                busy = busy,
                onBaseUrlChange = onServerBaseUrlChange,
                onApiKeyChange = onServerApiKeyChange,
                onConsentChange = onServerConsentChange,
                onProbeConsentChange = onServerProbeConsentChange,
                onCheckLink = onCheckLinkServer,
                onChooseApk = onChooseApkServer,
            )
        }
        item { LimitationsCard() }
    }
}

@Composable
private fun AppsContent(
    modifier: Modifier,
    appScan: com.dooz.shield.common.AppPermissionScan?,
    busy: Boolean,
    onScan: () -> Unit,
    onOpenSettings: (String) -> Unit,
) {
    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            PermissionsCard(
                appScan = appScan,
                busy = busy,
                onScan = onScan,
            )
        }
        val scan = appScan
        if (scan != null && scan.error == null) {
            items(scan.apps.ifEmpty { scan.risks }, key = { it.packageName }) { risk ->
                AppRiskItemCard(risk, onOpenSettings)
            }
        }
        item { LimitationsCard() }
    }
}

@Composable
private fun UpdateCard(
    update: ShieldUpdateSnapshot,
    onDownload: (String) -> Unit,
    onDismiss: () -> Unit,
    canRefresh: Boolean,
    onRefresh: () -> Unit,
) {
    val arabic = Locale.getDefault().language == "ar"
    val notes = if (arabic) update.brainNotesAr else update.brainNotesEn
    if (!update.updateAvailable && notes.isEmpty() && !canRefresh) return
    SectionCard(
        title = stringResource(R.string.update_available_title),
        description = stringResource(R.string.update_available_description),
    ) {
        TextButton(
            onClick = onRefresh,
            enabled = canRefresh,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.update_refresh))
        }
        if (update.updateAvailable) {
            Text(stringResource(R.string.update_version_format, update.appVersion))
            Button(onClick = { onDownload(update.apkUrl) }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.update_download))
            }
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.update_dismiss)) }
        }
        if (notes.isNotEmpty()) {
            Text(stringResource(R.string.update_brain_notes), fontWeight = FontWeight.Bold)
            notes.forEach { note -> Text(note, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@Composable
private fun ThreatsCard(
    threats: List<ShieldBrainThreat>,
    canRefresh: Boolean,
    onRefresh: () -> Unit,
) {
    val arabic = Locale.getDefault().language == "ar"
    SectionCard(
        title = stringResource(R.string.threats_title),
        description = stringResource(R.string.threats_description),
    ) {
        OutlinedButton(
            onClick = onRefresh,
            enabled = canRefresh,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.threats_refresh))
        }
        if (threats.isEmpty()) {
            Text(stringResource(R.string.threats_empty), style = MaterialTheme.typography.bodySmall)
        } else {
            threats.take(5).forEach { threat ->
                val title = if (arabic) threat.titleAr.ifBlank { threat.title } else threat.titleEn.ifBlank { threat.title }
                val what = if (arabic) threat.whatAr.ifBlank { threat.what } else threat.whatEn.ifBlank { threat.what }
                val defense = if (arabic) threat.defenseAr.ifBlank { threat.defense } else threat.defenseEn.ifBlank { threat.defense }
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(title, fontWeight = FontWeight.Bold)
                    if (what.isNotBlank()) Text(what, style = MaterialTheme.typography.bodySmall)
                    if (defense.isNotBlank()) Text(defense, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun HeroCard() {
    Card(
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.primaryContainer,
        ),
    ) {
        Column(
            modifier = Modifier.padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Surface(
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                shape = CircleShape,
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_shield),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(10.dp).size(26.dp),
                )
            }
            Text(
                text = stringResource(R.string.hero_badge),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            Text(
                text = stringResource(R.string.hero_title),
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            Text(
                text = stringResource(R.string.hero_description),
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            Text(
                text = stringResource(R.string.hero_disclaimer),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
        }
    }
}

@Composable
private fun SectionCard(
    title: String,
    description: String,
    content: @Composable ColumnScope.() -> Unit = {},
) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(title, style = MaterialTheme.typography.titleLarge)
            Text(
                description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            content()
        }
    }
}

@Composable
private fun LinkCard(
    link: String,
    networkConsent: Boolean,
    busy: Boolean,
    result: SecurityScanResult?,
    onLinkChange: (String) -> Unit,
    onNetworkConsentChange: (Boolean) -> Unit,
    onCheck: () -> Unit,
) {
    SectionCard(
        title = stringResource(R.string.action_link_title),
        description = stringResource(R.string.action_link_description),
    ) {
        OutlinedTextField(
            value = link,
            onValueChange = onLinkChange,
            modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.link_hint)) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        )
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Checkbox(
                checked = networkConsent,
                onCheckedChange = onNetworkConsentChange,
            )
            Text(
                stringResource(R.string.link_network_consent),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
        }
        Button(
            onClick = onCheck,
            enabled = !busy && link.isNotBlank(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                when {
                    busy -> stringResource(R.string.action_working)
                    networkConsent -> stringResource(R.string.action_check_link_network)
                    else -> stringResource(R.string.action_check_link)
                },
            )
        }
        result?.let { ScanResultCard(it) }
    }
}

@Composable
private fun ApkCard(
    busy: Boolean,
    result: SecurityScanResult?,
    onChooseApk: () -> Unit,
) {
    SectionCard(
        title = stringResource(R.string.action_apk_title),
        description = stringResource(R.string.action_apk_description),
    ) {
        OutlinedButton(
            onClick = onChooseApk,
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (busy) stringResource(R.string.action_working)
                else stringResource(R.string.action_choose_apk),
            )
        }
        result?.let { ScanResultCard(it) }
    }
}

@Composable
private fun ExternalScanCard(
    link: String,
    linkResult: SecurityScanResult?,
    apkResult: SecurityScanResult?,
    apiKey: String,
    externalConsent: Boolean,
    busy: Boolean,
    onApiKeyChange: (String) -> Unit,
    onExternalConsentChange: (Boolean) -> Unit,
    onCheckLinkExternal: () -> Unit,
    onChooseApkExternal: () -> Unit,
) {
    SectionCard(
        title = stringResource(R.string.external_scan_title),
        description = stringResource(R.string.external_scan_description),
    ) {
        OutlinedTextField(
            value = apiKey,
            onValueChange = onApiKeyChange,
            modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.external_api_key_hint)) },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        )
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Checkbox(
                checked = externalConsent,
                onCheckedChange = onExternalConsentChange,
            )
            Text(
                stringResource(R.string.external_upload_consent),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
        }
        Text(
            stringResource(R.string.external_api_key_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Button(
            onClick = onCheckLinkExternal,
            enabled = !busy && link.isNotBlank() && apiKey.isNotBlank() && externalConsent,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (busy) stringResource(R.string.action_working)
                else stringResource(R.string.external_check_link),
            )
        }
        OutlinedButton(
            onClick = onChooseApkExternal,
            enabled = !busy && apiKey.isNotBlank() && externalConsent,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.external_choose_apk))
        }
        linkResult?.let { ScanResultCard(it, includeLocal = false) }
        apkResult?.let { ScanResultCard(it, includeLocal = false) }
    }
}

@Composable
private fun ServerBrainCard(
    link: String,
    linkResult: SecurityScanResult?,
    apkResult: SecurityScanResult?,
    baseUrl: String,
    apiKey: String,
    consent: Boolean,
    probeConsent: Boolean,
    busy: Boolean,
    onBaseUrlChange: (String) -> Unit,
    onApiKeyChange: (String) -> Unit,
    onConsentChange: (Boolean) -> Unit,
    onProbeConsentChange: (Boolean) -> Unit,
    onCheckLink: () -> Unit,
    onChooseApk: () -> Unit,
) {
    SectionCard(
        title = stringResource(R.string.server_brain_title),
        description = stringResource(R.string.server_brain_description),
    ) {
        OutlinedTextField(
            value = baseUrl,
            onValueChange = onBaseUrlChange,
            modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.server_brain_base_url)) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        )
        OutlinedTextField(
            value = apiKey,
            onValueChange = onApiKeyChange,
            modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.server_brain_app_key)) },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        )
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Checkbox(checked = consent, onCheckedChange = onConsentChange)
            Text(
                stringResource(R.string.server_brain_consent),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
        }
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Checkbox(checked = probeConsent, onCheckedChange = onProbeConsentChange)
            Text(
                stringResource(R.string.server_brain_probe_consent),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
        }
        Text(
            stringResource(R.string.server_brain_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Button(
            onClick = onCheckLink,
            enabled = !busy && link.isNotBlank() && baseUrl.isNotBlank() && consent,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(if (busy) stringResource(R.string.action_working) else stringResource(R.string.server_brain_scan_link))
        }
        OutlinedButton(
            onClick = onChooseApk,
            enabled = !busy && baseUrl.isNotBlank() && consent,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.server_brain_scan_apk))
        }
        linkResult?.let { ScanResultCard(it, includeLocal = false) }
        apkResult?.let { ScanResultCard(it, includeLocal = false) }
    }
}

@Composable
private fun ServerBrainSection(
    analysis: ServerBrainAnalysis,
    resultKey: String,
) {
    var showFindings by rememberSaveable("$resultKey:server-findings") { mutableStateOf(false) }
    var showRecommendations by rememberSaveable("$resultKey:server-recommendations") { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            stringResource(R.string.server_brain_result_heading),
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.primary,
        )
        if (analysis.reportId.isNotBlank()) {
            Text(
                stringResource(R.string.server_brain_report_format, analysis.reportId),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
        }
        analysis.scope?.let {
            Text(stringResource(R.string.server_brain_scope_format, it), style = MaterialTheme.typography.bodySmall)
        }
        analysis.sha256?.let {
            Text(stringResource(R.string.server_brain_sha_format, it), style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        }
        analysis.size?.let {
            Text(stringResource(R.string.server_brain_size_format, it), style = MaterialTheme.typography.bodySmall)
        }
        analysis.network?.let {
            Text(stringResource(R.string.server_brain_network_format, it.value), style = MaterialTheme.typography.bodySmall)
        }
        analysis.error?.let {
            Text(
                stringResource(R.string.server_brain_error_format, it),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        if (analysis.findings.isNotEmpty()) {
            TextButton(onClick = { showFindings = !showFindings }, modifier = Modifier.fillMaxWidth()) {
                Text(
                    if (showFindings) stringResource(R.string.server_brain_hide_findings)
                    else stringResource(R.string.server_brain_show_findings, analysis.findings.size),
                )
            }
            if (showFindings) {
                analysis.findings.forEach { finding ->
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(finding.label, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold)
                        Text(finding.value, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        if (analysis.recommendations.isNotEmpty()) {
            TextButton(
                onClick = { showRecommendations = !showRecommendations },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.server_brain_recommendations))
            }
            if (showRecommendations) {
                analysis.recommendations.forEach { recommendation ->
                    Text("${recommendation.label}: ${recommendation.value}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun PermissionsCard(
    appScan: com.dooz.shield.common.AppPermissionScan?,
    busy: Boolean,
    onScan: () -> Unit,
) {
    SectionCard(
        title = stringResource(R.string.action_permissions_title),
        description = stringResource(R.string.action_permissions_description),
    ) {
        Button(
            onClick = onScan,
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (busy) stringResource(R.string.action_working)
                else stringResource(R.string.action_scan_permissions),
            )
        }
        val scan = appScan
        if (scan != null) {
            if (scan.error != null) {
                Text(
                    stringResource(R.string.error_generic),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            } else {
                Text(
                    stringResource(
                        R.string.permissions_scanned,
                        scan.scannedCount,
                        scan.risks.size,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                if (scan.apps.isEmpty() && scan.risks.isEmpty()) {
                    Text(
                        stringResource(R.string.permissions_empty),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Text(
                        stringResource(R.string.permissions_requested_note),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        stringResource(R.string.permissions_visibility_note),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun AppRiskItemCard(
    risk: AppRiskItem,
    onOpenSettings: (String) -> Unit,
) {
    var expanded by rememberSaveable(risk.packageName) { mutableStateOf(false) }
    var showOther by rememberSaveable(risk.packageName) { mutableStateOf(false) }
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                risk.label,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                risk.packageName,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(appOriginLabel(risk.origin), style = MaterialTheme.typography.bodySmall)
            if (risk.installSource != null) {
                Text(
                    stringResource(R.string.app_install_source_format, risk.installSource),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                Text(
                    stringResource(R.string.app_install_source_unknown),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                stringResource(R.string.permission_review_count, risk.reviews.size),
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                stringResource(R.string.app_granted_count, risk.grantedPermissions.size),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(
                onClick = { expanded = !expanded },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    if (expanded) stringResource(R.string.app_hide_details)
                    else stringResource(R.string.app_view_details),
                )
            }
            if (expanded) {
                if (risk.reviews.isEmpty() && risk.otherPermissions.isEmpty()) {
                    Text(stringResource(R.string.app_no_permissions))
                }
                risk.reviews.forEach { review -> PermissionReviewRow(review) }
                if (risk.otherPermissions.isNotEmpty()) {
                    TextButton(
                        onClick = { showOther = !showOther },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (showOther) stringResource(R.string.hide_other_permissions)
                            else stringResource(
                                R.string.show_other_permissions,
                                risk.otherPermissions.size,
                            ),
                        )
                    }
                    if (showOther) {
                        Text(
                            stringResource(R.string.other_permissions_title),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        risk.otherPermissions.forEach { review -> PermissionReviewRow(review) }
                    }
                }
                OutlinedButton(
                    onClick = { onOpenSettings(risk.packageName) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.open_app_settings))
                }
            }
        }
    }
}

@Composable
private fun appOriginLabel(origin: AppOrigin): String = when (origin) {
    AppOrigin.SYSTEM -> stringResource(R.string.app_origin_system)
    AppOrigin.USER -> stringResource(R.string.app_origin_user)
    AppOrigin.UNKNOWN -> stringResource(R.string.app_origin_unknown)
}

@Composable
private fun PermissionReviewRow(review: PermissionReview) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            permissionLabel(review.permission),
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
        )
        Text(
            review.permission,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            stringResource(
                R.string.permission_purpose_format,
                permissionPurpose(review.permission),
            ),
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            when (review.granted) {
                true -> stringResource(R.string.permission_granted)
                false -> stringResource(R.string.permission_not_granted)
                null -> stringResource(R.string.permission_grant_unknown)
            },
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            permissionAssessmentLabel(review.assessment),
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = permissionAssessmentColor(review.assessment),
        )
        if (review.assessment == PermissionAssessment.REVIEW ||
            review.assessment == PermissionAssessment.EXTRA_RISK
        ) {
            Text(
                permissionAssessmentReason(review.assessment),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun ScanResultCard(
    result: SecurityScanResult,
    includeLocal: Boolean = true,
) {
    val resultKey = "${result.subject}:${result.source.name}:$includeLocal"
    var showPermissions by rememberSaveable(resultKey) { mutableStateOf(false) }
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(7.dp),
        ) {
            Text(
                if (result.kind == ScanKind.LINK) stringResource(R.string.result_link)
                else stringResource(R.string.result_apk),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
            Text(result.subject, style = MaterialTheme.typography.bodyMedium)
            Text(
                when (result.source) {
                    ScanSource.LOCAL -> stringResource(R.string.scan_source_local)
                    ScanSource.EXTERNAL_PROVIDER ->
                        stringResource(R.string.scan_source_external_provider)
                    ScanSource.EXTERNAL_SANDBOX -> stringResource(R.string.scan_source_external)
                    ScanSource.ADB_EMULATOR -> stringResource(R.string.scan_source_adb)
                    ScanSource.SERVER_BRAIN -> stringResource(R.string.scan_source_server_brain)
                },
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                resultHeadline(result),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = verdictColor(result.report.verdict),
            )
            result.externalAnalysis?.let { analysis ->
                ExternalAnalysisSection(analysis, resultKey)
            }
            result.serverAnalysis?.let { analysis ->
                ServerBrainSection(analysis, resultKey)
            }
            if (includeLocal && (result.externalAnalysis != null || result.serverAnalysis != null)) {
                Text(
                    stringResource(R.string.local_details_heading),
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            if (includeLocal) {
                result.details.forEach { detail ->
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            detail.label,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(detail.value, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                result.report.evidence.forEach { code ->
                    Text(
                        "• ${evidenceLabel(code)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (result.permissionReviews.isNotEmpty() || result.otherPermissions.isNotEmpty()) {
                if (!includeLocal) {
                    Text(
                        stringResource(R.string.local_manifest_permissions_heading),
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                TextButton(
                    onClick = { showPermissions = !showPermissions },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        if (showPermissions) stringResource(R.string.hide_requested_permissions)
                        else stringResource(
                            R.string.show_requested_permissions,
                            result.permissionReviews.size + result.otherPermissions.size,
                        ),
                    )
                }
                if (showPermissions) {
                    Text(
                        stringResource(R.string.local_manifest_permissions_note),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    result.permissionReviews.forEach { review -> PermissionReviewRow(review) }
                    result.otherPermissions.forEach { review -> PermissionReviewRow(review) }
                }
            }
        }
    }
}

@Composable
private fun ExternalAnalysisSection(
    analysis: ExternalSandboxAnalysis,
    resultKey: String,
) {
    var showFindings by rememberSaveable("$resultKey:findings") { mutableStateOf(false) }
    var showBehavior by rememberSaveable("$resultKey:behavior") { mutableStateOf(false) }
    var showPermissions by rememberSaveable("$resultKey:permissions") { mutableStateOf(false) }
    var showSuspicious by rememberSaveable("$resultKey:suspicious") { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            stringResource(R.string.external_analysis_heading),
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.primary,
        )
        Text(
            stringResource(R.string.external_provider_format, analysis.provider),
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            stringResource(
                R.string.external_status_format,
                externalStatusLabel(analysis.status),
            ),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (analysis.analysisId.isNotBlank()) {
            Text(
                stringResource(R.string.external_analysis_id_format, analysis.analysisId),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
        }
        if (analysis.hasEngineStats()) {
            Text(
                externalEngineSummary(analysis),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        analysis.error?.let { code ->
            Text(
                stringResource(
                    R.string.external_error_format,
                    stringResource(ExternalErrorPolicy.messageResource(code)),
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        analysis.reportUrl?.let { url ->
            Text(
                stringResource(R.string.external_report_format, url),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
        }
        if (analysis.findings.isNotEmpty()) {
            TextButton(
                onClick = { showFindings = !showFindings },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    if (showFindings) stringResource(R.string.external_findings_hide)
                    else stringResource(
                        R.string.external_findings_show,
                        analysis.findings.size,
                    ),
                )
            }
            if (showFindings) {
                analysis.findings.forEach { finding ->
                    val category = finding.value.substringBefore(':')
                    val rawResult = finding.value.substringAfter(':', "").trim()
                    Text(
                        buildString {
                            append(finding.label).append(": ")
                            append(externalCategoryLabel(category))
                            if (rawResult.isNotBlank()) append(" — ").append(rawResult)
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
        when (analysis.behaviorStatus) {
            ExternalBehaviorStatus.NOT_APPLICABLE -> Text(
                stringResource(R.string.external_behavior_not_applicable),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            ExternalBehaviorStatus.UNAVAILABLE -> Text(
                stringResource(R.string.external_behavior_unavailable),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            ExternalBehaviorStatus.AVAILABLE -> {
                if (analysis.behavior.isEmpty()) {
                    Text(
                        stringResource(R.string.external_behavior_empty),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    TextButton(
                        onClick = { showBehavior = !showBehavior },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (showBehavior) stringResource(R.string.external_behavior_hide)
                            else stringResource(
                                R.string.external_behavior_show,
                                analysis.behavior.size,
                            ),
                        )
                    }
                    if (showBehavior) {
                        analysis.behavior.forEach { observation ->
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    externalBehaviorLabel(observation.label),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(observation.value, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
        }
        if (analysis.requestedPermissions.isNotEmpty()) {
            TextButton(
                onClick = { showPermissions = !showPermissions },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    if (showPermissions) stringResource(R.string.external_requested_permissions_hide)
                    else stringResource(
                        R.string.external_requested_permissions_show,
                        analysis.requestedPermissions.size,
                    ),
                )
            }
            if (showPermissions) {
                Text(
                    stringResource(R.string.external_requested_permissions_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                analysis.requestedPermissions.forEach { permission ->
                    PermissionReviewRow(
                        PermissionReviewPolicy.review(permission, AppCategory.UNDEFINED)
                            .copy(granted = null),
                    )
                }
            }
        } else if (analysis.behaviorStatus == ExternalBehaviorStatus.AVAILABLE) {
            Text(
                stringResource(R.string.external_no_requested_permissions),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else if (analysis.behaviorStatus == ExternalBehaviorStatus.UNAVAILABLE) {
            Text(
                stringResource(R.string.external_requested_permissions_unavailable),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (analysis.suspiciousBehavior.isNotEmpty()) {
            TextButton(
                onClick = { showSuspicious = !showSuspicious },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    if (showSuspicious) stringResource(R.string.external_suspicious_hide)
                    else stringResource(
                        R.string.external_suspicious_show,
                        analysis.suspiciousBehavior.size,
                    ),
                )
            }
            if (showSuspicious) {
                analysis.suspiciousBehavior.forEach { finding ->
                    Text(
                        "${externalBehaviorLabel(finding.label)}: ${finding.value}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        } else if (analysis.behaviorStatus == ExternalBehaviorStatus.AVAILABLE) {
            Text(
                stringResource(R.string.external_suspicious_empty),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else if (analysis.behaviorStatus == ExternalBehaviorStatus.UNAVAILABLE) {
            Text(
                stringResource(R.string.external_suspicious_unavailable),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        analysis.providerNote?.let { note ->
            Text(
                externalProviderNote(note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun ExternalSandboxAnalysis.hasEngineStats(): Boolean =
    maliciousEngines != null || suspiciousEngines != null || harmlessEngines != null ||
        undetectedEngines != null || totalEngines != null

@Composable
private fun externalEngineSummary(analysis: ExternalSandboxAnalysis): String {
    val unknown = stringResource(R.string.external_count_unknown)
    fun count(value: Int?): String = value?.toString() ?: unknown
    return stringResource(
        R.string.external_engine_summary,
        count(analysis.maliciousEngines),
        count(analysis.suspiciousEngines),
        count(analysis.harmlessEngines),
        count(analysis.undetectedEngines),
        count(analysis.totalEngines),
    )
}

@Composable
private fun externalStatusLabel(status: String): String = when (status.lowercase()) {
    "completed" -> stringResource(R.string.external_status_completed)
    "queued" -> stringResource(R.string.external_status_queued)
    "in-progress", "in_progress" -> stringResource(R.string.external_status_in_progress)
    "failed" -> stringResource(R.string.external_status_failed)
    "error" -> stringResource(R.string.external_status_error)
    "not_attempted" -> stringResource(R.string.external_status_not_attempted)
    else -> stringResource(R.string.external_status_unknown)
}

@Composable
private fun externalCategoryLabel(category: String): String = when (category.lowercase()) {
    "malicious" -> stringResource(R.string.external_category_malicious)
    "suspicious" -> stringResource(R.string.external_category_suspicious)
    "harmless" -> stringResource(R.string.external_category_harmless)
    "undetected" -> stringResource(R.string.external_category_undetected)
    "timeout", "confirmed-timeout" -> stringResource(R.string.external_category_timeout)
    "failure" -> stringResource(R.string.external_category_failure)
    "type-unsupported" -> stringResource(R.string.external_category_unsupported)
    else -> category
}

@Composable
private fun externalBehaviorLabel(code: String): String = when (code) {
    "commands" -> stringResource(R.string.external_behavior_commands)
    "files_written" -> stringResource(R.string.external_behavior_files_written)
    "files_deleted" -> stringResource(R.string.external_behavior_files_deleted)
    "files_opened" -> stringResource(R.string.external_behavior_files_opened)
    "activities" -> stringResource(R.string.external_behavior_activities)
    "highlighted_calls" -> stringResource(R.string.external_behavior_highlighted_calls)
    "processes_injected" -> stringResource(R.string.external_behavior_processes_injected)
    "services" -> stringResource(R.string.external_behavior_services)
    "dns" -> stringResource(R.string.external_behavior_dns)
    "network" -> stringResource(R.string.external_behavior_network)
    "final_url" -> stringResource(R.string.external_behavior_final_url)
    "redirect_chain" -> stringResource(R.string.external_behavior_redirect_chain)
    "http_status" -> stringResource(R.string.external_behavior_http_status)
    "response_bytes" -> stringResource(R.string.external_behavior_response_bytes)
    "url_categories" -> stringResource(R.string.external_behavior_url_categories)
    "sigma" -> stringResource(R.string.external_behavior_sigma)
    "signature" -> stringResource(R.string.external_behavior_signature)
    "ids_alert" -> stringResource(R.string.external_behavior_ids_alert)
    "sandbox_verdict" -> stringResource(R.string.external_behavior_sandbox_verdict)
    "url_category" -> stringResource(R.string.external_behavior_url_category)
    else -> code
}

@Composable
private fun externalProviderNote(code: String): String = when (code) {
    "BEHAVIOR_NOT_AVAILABLE" -> stringResource(R.string.external_note_behavior_unavailable)
    "URL_OBSERVATIONS_UNAVAILABLE" -> stringResource(R.string.external_note_url_unavailable)
    "BEHAVIOR_EXCERPT_LIMITED" -> stringResource(R.string.external_note_excerpt_limited)
    "FINDINGS_EXCERPT_LIMITED" -> stringResource(R.string.external_note_findings_limited)
    else -> code
}

@Composable
private fun resultHeadline(result: SecurityScanResult): String {
    val evidence = result.report.evidence
    val analysis = result.externalAnalysis
    return when {
        result.serverAnalysis != null -> verdictLabel(result.report.verdict)
        result.kind == ScanKind.LINK && evidence.contains("INVALID_LINK_SYNTAX") ->
            stringResource(R.string.result_link_invalid)
        result.kind == ScanKind.APK && evidence.contains("INVALID_APK_STRUCTURE") ->
            stringResource(R.string.result_apk_invalid)
        analysis != null && analysis.error == null &&
            ExternalAnalysisPolicy.hasMaliciousDetection(analysis) ->
            stringResource(R.string.result_external_malicious)
        analysis != null && analysis.error == null &&
            ExternalAnalysisPolicy.hasSuspiciousEngineDetection(analysis) ->
            stringResource(R.string.result_external_suspicious)
        analysis != null && analysis.error == null && analysis.suspiciousBehavior.isNotEmpty() ->
            stringResource(R.string.result_external_behavior_review)
        result.report.verdict == Verdict.MALICIOUS -> verdictLabel(result.report.verdict)
        analysis != null && analysis.error != null &&
            analysis.error != "EXTERNAL_NOT_ATTEMPTED_INVALID" ->
            stringResource(R.string.result_external_error)
        analysis != null && analysis.error == null &&
            analysis.maliciousEngines == 0 && analysis.suspiciousEngines == 0 &&
            result.report.verdict != Verdict.SUSPICIOUS && result.report.verdict != Verdict.ERROR ->
            stringResource(R.string.result_external_no_detections)
        result.kind == ScanKind.LINK && evidence.contains("LOCAL_DOMAIN_DENYLIST_MATCH") ->
            verdictLabel(result.report.verdict)
        result.kind == ScanKind.LINK && evidence.contains("LINK_NETWORK_INCOMPLETE") ->
            stringResource(R.string.result_link_network_incomplete)
        result.kind == ScanKind.LINK && evidence.contains("LINK_NETWORK_INSPECTED") &&
            result.report.verdict == Verdict.SUSPICIOUS -> verdictLabel(Verdict.SUSPICIOUS)
        result.kind == ScanKind.LINK && evidence.contains("LINK_NETWORK_INSPECTED") ->
            stringResource(R.string.result_link_network_checked)
        result.kind == ScanKind.LINK -> stringResource(R.string.result_link_checked)
        result.kind == ScanKind.APK && evidence.contains("APK_STATIC_INDICATORS_REVIEW") ->
            stringResource(R.string.result_apk_static_review)
        result.kind == ScanKind.APK && evidence.contains("APK_STRUCTURE_CHECK_ONLY") ->
            stringResource(R.string.result_apk_checked)
        else -> verdictLabel(result.report.verdict)
    }
}

@Composable
private fun LimitationsCard() {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                stringResource(R.string.limitations_title),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                stringResource(R.string.limitations_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun ErrorCard() {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Text(
            stringResource(R.string.error_generic),
            modifier = Modifier.padding(16.dp),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
        )
    }
}

@Composable
private fun verdictLabel(verdict: Verdict): String = when (verdict) {
    Verdict.SAFE -> stringResource(R.string.verdict_safe)
    Verdict.CLEAN -> stringResource(R.string.verdict_clean)
    Verdict.SUSPICIOUS -> stringResource(R.string.verdict_suspicious)
    Verdict.MALICIOUS -> stringResource(R.string.verdict_malicious)
    Verdict.DEFERRED -> stringResource(R.string.verdict_deferred)
    Verdict.ERROR -> stringResource(R.string.verdict_error)
    Verdict.REMEDIATED -> stringResource(R.string.verdict_remediated)
}

@Composable
private fun verdictColor(verdict: Verdict): Color = when (verdict) {
    Verdict.SAFE, Verdict.CLEAN, Verdict.REMEDIATED -> MaterialTheme.colorScheme.primary
    Verdict.SUSPICIOUS, Verdict.MALICIOUS -> Color(0xFFB26A00)
    Verdict.DEFERRED -> MaterialTheme.colorScheme.onSurfaceVariant
    Verdict.ERROR -> MaterialTheme.colorScheme.error
}

@Composable
private fun permissionLabel(permission: String): String = when (shortPermission(permission)) {
    "CAMERA" -> stringResource(R.string.permission_camera)
    "RECORD_AUDIO" -> stringResource(R.string.permission_microphone)
    "INTERNET" -> stringResource(R.string.permission_internet)
    "ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION" ->
        stringResource(R.string.permission_location)
    "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS" -> stringResource(R.string.permission_contacts)
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CELL_BROADCASTS" ->
        stringResource(R.string.permission_sms)
    "READ_CALL_LOG", "WRITE_CALL_LOG", "READ_PHONE_STATE", "CALL_PHONE", "ANSWER_PHONE_CALLS" ->
        stringResource(R.string.permission_calls)
    "MANAGE_EXTERNAL_STORAGE" -> stringResource(R.string.permission_broad_storage)
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
    "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "ACCESS_MEDIA_LOCATION" ->
        stringResource(R.string.permission_storage)
    "ACCESSIBILITY", "BIND_ACCESSIBILITY_SERVICE" -> stringResource(R.string.permission_accessibility)
    "BIND_NOTIFICATION_LISTENER_SERVICE" -> stringResource(R.string.permission_notification_listener)
    "SYSTEM_ALERT_WINDOW" -> stringResource(R.string.permission_overlay)
    "REQUEST_INSTALL_PACKAGES" -> stringResource(R.string.permission_install_apps)
    "REQUEST_DELETE_PACKAGES" -> stringResource(R.string.permission_delete_apps)
    "QUERY_ALL_PACKAGES" -> stringResource(R.string.permission_package_visibility)
    "POST_NOTIFICATIONS" -> stringResource(R.string.permission_notifications)
    "ACTIVITY_RECOGNITION" -> stringResource(R.string.permission_activity)
    "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "NEARBY_WIFI_DEVICES" ->
        stringResource(R.string.permission_bluetooth)
    else -> stringResource(R.string.permission_other)
}

@Composable
private fun permissionPurpose(permission: String): String = when (shortPermission(permission)) {
    "CAMERA" -> stringResource(R.string.permission_purpose_camera)
    "RECORD_AUDIO" -> stringResource(R.string.permission_purpose_microphone)
    "INTERNET" -> stringResource(R.string.permission_purpose_internet)
    "ACCESS_BACKGROUND_LOCATION" -> stringResource(R.string.permission_purpose_background_location)
    "ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION" -> stringResource(R.string.permission_purpose_location)
    "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS" -> stringResource(R.string.permission_purpose_contacts)
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CELL_BROADCASTS" ->
        stringResource(R.string.permission_purpose_sms)
    "READ_CALL_LOG", "WRITE_CALL_LOG", "READ_PHONE_STATE", "CALL_PHONE", "ANSWER_PHONE_CALLS" ->
        stringResource(R.string.permission_purpose_calls)
    "MANAGE_EXTERNAL_STORAGE" -> stringResource(R.string.permission_purpose_broad_storage)
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
    "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "ACCESS_MEDIA_LOCATION" ->
        stringResource(R.string.permission_purpose_storage)
    "ACCESSIBILITY", "BIND_ACCESSIBILITY_SERVICE" -> stringResource(R.string.permission_purpose_accessibility)
    "BIND_NOTIFICATION_LISTENER_SERVICE" -> stringResource(R.string.permission_purpose_notification_listener)
    "SYSTEM_ALERT_WINDOW" -> stringResource(R.string.permission_purpose_overlay)
    "REQUEST_INSTALL_PACKAGES" -> stringResource(R.string.permission_purpose_install)
    "REQUEST_DELETE_PACKAGES" -> stringResource(R.string.permission_purpose_delete_apps)
    "QUERY_ALL_PACKAGES" -> stringResource(R.string.permission_purpose_package_visibility)
    "POST_NOTIFICATIONS" -> stringResource(R.string.permission_purpose_notifications)
    "ACTIVITY_RECOGNITION" -> stringResource(R.string.permission_purpose_activity)
    "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "NEARBY_WIFI_DEVICES" ->
        stringResource(R.string.permission_purpose_bluetooth)
    else -> stringResource(R.string.permission_purpose_normal)
}

@Composable
private fun permissionAssessmentLabel(assessment: PermissionAssessment): String = when (assessment) {
    PermissionAssessment.EXPECTED -> stringResource(R.string.permission_assessment_expected)
    PermissionAssessment.REVIEW -> stringResource(R.string.permission_assessment_review)
    PermissionAssessment.EXTRA_RISK -> stringResource(R.string.permission_assessment_extra)
    PermissionAssessment.NORMAL -> stringResource(R.string.permission_assessment_normal)
}

@Composable
private fun permissionAssessmentReason(assessment: PermissionAssessment): String = when (assessment) {
    PermissionAssessment.EXPECTED -> stringResource(R.string.permission_reason_expected)
    PermissionAssessment.REVIEW -> stringResource(R.string.permission_reason_review)
    PermissionAssessment.EXTRA_RISK -> stringResource(R.string.permission_reason_extra)
    PermissionAssessment.NORMAL -> stringResource(R.string.permission_reason_normal)
}

@Composable
private fun permissionAssessmentColor(assessment: PermissionAssessment): Color = when (assessment) {
    PermissionAssessment.EXPECTED -> MaterialTheme.colorScheme.primary
    PermissionAssessment.REVIEW -> Color(0xFFB26A00)
    PermissionAssessment.EXTRA_RISK -> MaterialTheme.colorScheme.error
    PermissionAssessment.NORMAL -> MaterialTheme.colorScheme.onSurfaceVariant
}

private fun shortPermission(permission: String): String =
    permission.trim().substringAfterLast('.').uppercase()

@Composable
private fun evidenceLabel(code: String): String = when (code) {
    "URL_SYNTAX_ONLY" -> stringResource(R.string.evidence_url_syntax_only)
    "LINK_REPUTATION_NOT_CHECKED" -> stringResource(R.string.evidence_link_reputation_not_checked)
    "INVALID_LINK_SYNTAX" -> stringResource(R.string.evidence_invalid_link_syntax)
    "LOCAL_DOMAIN_DENYLIST_MATCH" -> stringResource(R.string.evidence_local_domain_denylist_match)
    "LINK_NETWORK_INSPECTED" -> stringResource(R.string.evidence_link_network_inspected)
    "LINK_NETWORK_INCOMPLETE" -> stringResource(R.string.evidence_link_network_incomplete)
    "LINK_NETWORK_NOT_ATTEMPTED" -> stringResource(R.string.evidence_link_network_not_attempted)
    "LINK_INVALID_URL", "LINK_INVALID_REDIRECT" -> stringResource(R.string.error_invalid_link_network)
    "LINK_HOST_UNREACHABLE" -> stringResource(R.string.error_link_host_unreachable)
    "LINK_TLS_ERROR" -> stringResource(R.string.error_link_tls)
    "LINK_NETWORK_TIMEOUT" -> stringResource(R.string.error_link_timeout)
    "LINK_REDIRECT_LIMIT" -> stringResource(R.string.error_link_redirect_limit)
    "LINK_NETWORK_ERROR" -> stringResource(R.string.error_link_network)
    "APK_STRUCTURE_CHECK_ONLY" -> stringResource(R.string.evidence_apk_structure_only)
    "APK_STATIC_INDICATORS_REVIEW" -> stringResource(R.string.evidence_apk_static_indicators)
    "INVALID_APK_STRUCTURE" -> stringResource(R.string.evidence_invalid_apk_structure)
    "APK_FILE_TOO_LARGE" -> stringResource(R.string.evidence_apk_too_large)
    "APK_READ_ERROR", "APK_INPUT_ERROR" -> stringResource(R.string.evidence_apk_read_error)
    "KNOWN_BAD_HASH_MATCH" -> stringResource(R.string.evidence_known_bad_hash)
    "ISOLATED_APK_EXECUTION_REQUIRED" -> stringResource(R.string.evidence_isolated_apk_required)
    "EXTERNAL_PROVIDER_RESULT" -> stringResource(R.string.evidence_external_provider_result)
    "EXTERNAL_BEHAVIOR_AVAILABLE" -> stringResource(R.string.evidence_external_behavior_available)
    "EXTERNAL_BEHAVIOR_UNAVAILABLE" ->
        stringResource(R.string.evidence_external_behavior_unavailable)
    "EXTERNAL_SCAN_INCOMPLETE" -> stringResource(R.string.evidence_external_scan_incomplete)
    else -> if (code.startsWith("EXTERNAL_") || code == "APK_READ_ERROR") {
        stringResource(ExternalErrorPolicy.messageResource(code))
    } else {
        stringResource(R.string.evidence_generic)
    }
}
