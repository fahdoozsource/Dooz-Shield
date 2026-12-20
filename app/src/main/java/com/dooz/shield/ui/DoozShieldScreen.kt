package com.dooz.shield.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.dooz.shield.R
import com.dooz.shield.common.AppRiskItem
import com.dooz.shield.common.PermissionAssessment
import com.dooz.shield.common.PermissionReview
import com.dooz.shield.common.SecurityScanResult
import com.dooz.shield.common.ScanKind
import com.dooz.shield.common.Verdict

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DoozShieldScreen(viewModel: ShieldViewModel) {
    val results by viewModel.results.collectAsState()
    val appScan by viewModel.appScan.collectAsState()
    val busy by viewModel.busy.collectAsState()
    val error by viewModel.error.collectAsState()
    var link by rememberSaveable { mutableStateOf("") }
    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
        onResult = { uri -> uri?.let(viewModel::scanApk) },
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
        containerColor = MaterialTheme.colorScheme.background,
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(innerPadding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item { HeroCard() }
            if (error) item { ErrorCard() }
            item {
                LinkCard(
                    link = link,
                    busy = busy,
                    result = results.firstOrNull { it.kind == ScanKind.LINK },
                    onLinkChange = { link = it },
                    onCheck = { viewModel.checkLink(link) },
                )
            }
            item {
                ApkCard(
                    busy = busy,
                    result = results.firstOrNull { it.kind == ScanKind.APK },
                    onChooseApk = {
                        apkPicker.launch(
                            arrayOf(
                                "application/vnd.android.package-archive",
                                "application/octet-stream",
                            ),
                        )
                    },
                )
            }
            item {
                PermissionsCard(
                    appScan = appScan,
                    busy = busy,
                    onScan = viewModel::refreshAppRisks,
                )
            }
            val scan = appScan
            if (scan != null && scan.error == null && scan.risks.isNotEmpty()) {
                items(scan.risks, key = { it.packageName }) { risk ->
                    AppRiskItemCard(risk, viewModel::openAppSettings)
                }
            }
            item { LimitationsCard() }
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
    content: @Composable ColumnScope.() -> Unit,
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
    busy: Boolean,
    result: SecurityScanResult?,
    onLinkChange: (String) -> Unit,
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
        Button(
            onClick = onCheck,
            enabled = !busy && link.isNotBlank(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (busy) stringResource(R.string.action_working)
                else stringResource(R.string.action_check_link),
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
                if (scan.risks.isEmpty()) {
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
    var showOther by rememberSaveable(risk.packageName) { mutableStateOf(false) }
    val reviews = risk.reviews.ifEmpty {
        risk.permissions.map { PermissionReview(it, PermissionAssessment.REVIEW) }
    }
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
            Text(
                stringResource(R.string.permission_review_count, reviews.size),
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
            )
            reviews.forEach { review -> PermissionReviewRow(review) }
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
private fun ScanResultCard(result: SecurityScanResult) {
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
            Text(
                result.subject,
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                resultHeadline(result),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = verdictColor(result.report.verdict),
            )
            result.details.forEach { detail ->
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        detail.label,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        detail.value,
                        style = MaterialTheme.typography.bodyMedium,
                    )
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
    }
}

@Composable
private fun resultHeadline(result: SecurityScanResult): String {
    val evidence = result.report.evidence
    return when {
        result.report.verdict == Verdict.MALICIOUS -> verdictLabel(result.report.verdict)
        result.kind == ScanKind.LINK && evidence.contains("INVALID_LINK_SYNTAX") ->
            stringResource(R.string.result_link_invalid)
        result.kind == ScanKind.LINK && evidence.contains("LOCAL_DOMAIN_DENYLIST_MATCH") ->
            verdictLabel(result.report.verdict)
        result.kind == ScanKind.LINK -> stringResource(R.string.result_link_checked)
        result.kind == ScanKind.APK && evidence.contains("INVALID_APK_STRUCTURE") ->
            stringResource(R.string.result_apk_invalid)
        result.kind == ScanKind.APK && evidence.contains("APK_STRUCTURE_CHECK_ONLY") ->
            stringResource(R.string.result_apk_checked)
        else -> verdictLabel(result.report.verdict)
    }
}

@Composable
private fun EmptyResultsCard() {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Text(
            stringResource(R.string.results_empty),
            modifier = Modifier.padding(18.dp),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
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
    "APK_STRUCTURE_CHECK_ONLY" -> stringResource(R.string.evidence_apk_structure_only)
    "INVALID_APK_STRUCTURE" -> stringResource(R.string.evidence_invalid_apk_structure)
    "APK_FILE_TOO_LARGE" -> stringResource(R.string.evidence_apk_too_large)
    "APK_READ_ERROR", "APK_INPUT_ERROR" -> stringResource(R.string.evidence_apk_read_error)
    "KNOWN_BAD_HASH_MATCH" -> stringResource(R.string.evidence_known_bad_hash)
    else -> stringResource(R.string.evidence_generic)
}
