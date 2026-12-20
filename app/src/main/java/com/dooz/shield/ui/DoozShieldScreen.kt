package com.dooz.shield.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.dooz.shield.R
import com.dooz.shield.common.AgentId
import com.dooz.shield.common.EventType
import com.dooz.shield.common.LifecycleState
import com.dooz.shield.common.ManagerDebugState
import com.dooz.shield.common.TimelineEntry
import com.dooz.shield.common.Verdict

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DoozShieldScreen(viewModel: ShieldViewModel) {
    val timeline by viewModel.timeline.collectAsState()
    val debug by viewModel.debug.collectAsState()
    val state by viewModel.state.collectAsState()
    val demoRunning by viewModel.demoRunning.collectAsState()
    var link by rememberSaveable { mutableStateOf("") }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(stringResource(R.string.app_name), fontWeight = FontWeight.Bold)
                        Text(
                            stringResource(R.string.app_tagline),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    Icon(
                        painter = androidx.compose.ui.res.painterResource(R.drawable.ic_shield),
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
            contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 12.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            item { HeroCard() }
            item { StatusCard(state) }
            item { MetricsCard(debug) }
            item {
                ActionsCard(
                    demoRunning = demoRunning,
                    link = link,
                    onLinkChange = { link = it },
                    onRunDemo = viewModel::runDemo,
                    onSleep = viewModel::sleepNow,
                    onCheckLink = {
                        viewModel.checkLink(link)
                        link = ""
                    },
                )
            }
            item { PrivacyAndBatteryCard() }
            item {
                Text(
                    text = stringResource(R.string.timeline_title),
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
            if (timeline.isEmpty()) {
                item { EmptyTimeline() }
            } else {
                item {
                    Text(
                        text = stringResource(R.string.timeline_count, timeline.size),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                items(timeline, key = { "${it.id}:${it.eventId}:${it.timestampMs}" }) { entry ->
                    TimelineItem(entry)
                }
            }
        }
    }
}

@Composable
private fun HeroCard() {
    Card(
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.cardColors(containerColor = Color.Transparent),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    brush = Brush.linearGradient(
                        colors = listOf(Color(0xFF0E4F45), Color(0xFF176B5B), Color(0xFF7A5AF8)),
                    ),
                    shape = RoundedCornerShape(28.dp),
                )
                .padding(24.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Surface(color = Color.White.copy(alpha = 0.16f), shape = CircleShape) {
                        Icon(
                            painter = androidx.compose.ui.res.painterResource(R.drawable.ic_shield),
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.padding(10.dp).size(28.dp),
                        )
                    }
                    Spacer(Modifier.weight(1f))
                    Surface(color = Color.White.copy(alpha = 0.18f), shape = RoundedCornerShape(50)) {
                        Text(
                            text = stringResource(R.string.hero_demo_badge),
                            color = Color.White,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        )
                    }
                }
                Text(
                    text = stringResource(R.string.hero_eyebrow),
                    color = Color.White.copy(alpha = 0.78f),
                    style = MaterialTheme.typography.labelMedium,
                    letterSpacing = 1.1.sp,
                )
                Text(
                    text = stringResource(R.string.hero_title),
                    color = Color.White,
                    style = MaterialTheme.typography.headlineMedium,
                )
                Text(
                    text = stringResource(R.string.hero_description),
                    color = Color.White.copy(alpha = 0.88f),
                    style = MaterialTheme.typography.bodyLarge,
                )
                Text(
                    text = stringResource(R.string.hero_privacy),
                    color = Color.White.copy(alpha = 0.78f),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

@Composable
private fun StatusCard(state: LifecycleState) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Surface(color = MaterialTheme.colorScheme.primaryContainer, shape = CircleShape) {
                Icon(
                    painter = androidx.compose.ui.res.painterResource(R.drawable.ic_shield),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(10.dp).size(24.dp),
                )
            }
            Column {
                Text(statusLabel(state), style = MaterialTheme.typography.titleMedium)
                Text(
                    stringResource(R.string.app_tagline),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun MetricsCard(debug: ManagerDebugState) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Metric(
                modifier = Modifier.weight(1f),
                label = stringResource(R.string.metric_wakes),
                value = stringResource(R.string.metric_value_count, debug.wakeCount),
            )
            Metric(
                modifier = Modifier.weight(1f),
                label = stringResource(R.string.metric_active_time),
                value = stringResource(R.string.metric_value_ms, debug.activeTimeMs),
            )
            Metric(
                modifier = Modifier.weight(1f),
                label = stringResource(R.string.metric_screen_offs),
                value = stringResource(R.string.metric_value_count, debug.screenOffCount),
            )
        }
    }
}

@Composable
private fun Metric(modifier: Modifier, label: String, value: String) {
    Column(modifier = modifier) {
        Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Text(
            label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun ActionsCard(
    demoRunning: Boolean,
    link: String,
    onLinkChange: (String) -> Unit,
    onRunDemo: () -> Unit,
    onSleep: () -> Unit,
    onCheckLink: () -> Unit,
) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(stringResource(R.string.actions_title), style = MaterialTheme.typography.titleLarge)
            Text(
                stringResource(R.string.actions_description),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(onClick = onRunDemo, enabled = !demoRunning, modifier = Modifier.fillMaxWidth()) {
                Text(if (demoRunning) stringResource(R.string.demo_running) else stringResource(R.string.action_run_demo))
            }
            OutlinedButton(onClick = onSleep, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.action_sleep_now))
            }
            OutlinedTextField(
                value = link,
                onValueChange = onLinkChange,
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.link_hint)) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            )
            Button(onClick = onCheckLink, enabled = link.isNotBlank(), modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.action_check_link))
            }
            Text(
                stringResource(R.string.link_check_description),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                stringResource(R.string.demo_disclaimer),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun PrivacyAndBatteryCard() {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            InfoSection(
                icon = R.drawable.ic_privacy,
                title = stringResource(R.string.privacy_title),
                body = stringResource(R.string.privacy_body),
            )
            InfoSection(
                icon = R.drawable.ic_battery,
                title = stringResource(R.string.battery_title),
                body = stringResource(R.string.battery_body),
            )
            InfoSection(
                icon = R.drawable.ic_shield,
                title = stringResource(R.string.limitations_title),
                body = stringResource(R.string.limitations_body),
            )
        }
    }
}

@Composable
private fun InfoSection(icon: Int, title: String, body: String) {
    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Icon(
            painter = androidx.compose.ui.res.painterResource(icon),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(24.dp),
        )
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(body, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun EmptyTimeline() {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Text(
            stringResource(R.string.timeline_empty),
            modifier = Modifier.padding(20.dp),
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun TimelineItem(entry: TimelineEntry) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "${agentLabel(entry.agentId)} • ${eventLabel(entry.eventType)}",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    verdictLabel(entry.verdict),
                    color = verdictColor(entry.verdict),
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                )
            }
            Text(
                "${actionLabel(entry.action)} • ${stringResource(R.string.metric_value_ms, entry.durationMs)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            entry.evidence.forEach { code ->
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
private fun statusLabel(state: LifecycleState): String = when (state) {
    LifecycleState.SLEEPING -> stringResource(R.string.status_sleeping)
    LifecycleState.WAKING -> stringResource(R.string.status_waking)
    LifecycleState.ACTIVE -> stringResource(R.string.status_active)
    LifecycleState.REPORTING -> stringResource(R.string.status_reporting)
}

@Composable
private fun agentLabel(id: AgentId): String = when (id) {
    AgentId.MANAGER -> stringResource(R.string.agent_manager)
    AgentId.PURIFIER -> stringResource(R.string.agent_purifier)
    AgentId.SAQR -> stringResource(R.string.agent_saqr)
    AgentId.DER3 -> stringResource(R.string.agent_der)
    AgentId.KASHEF -> stringResource(R.string.agent_kashef)
    AgentId.BAHETH -> stringResource(R.string.agent_baheth)
}

@Composable
private fun eventLabel(type: EventType): String = when (type) {
    EventType.BASELINE -> stringResource(R.string.event_baseline)
    EventType.PACKAGE_CHANGED -> stringResource(R.string.event_package_changed)
    EventType.FILE_SCAN -> stringResource(R.string.event_file_scan)
    EventType.DOWNLOAD_STARTED -> stringResource(R.string.event_download_started)
    EventType.LINK_CLICKED -> stringResource(R.string.event_link_clicked)
    EventType.PERMISSION_ACCESSED -> stringResource(R.string.event_permission_accessed)
    EventType.DELTA_REFRESH -> stringResource(R.string.event_delta_refresh)
    EventType.PURIFIER_ESCALATION -> stringResource(R.string.event_purifier_escalation)
    EventType.SCREEN_OFF -> stringResource(R.string.event_screen_off)
}

@Composable
private fun verdictLabel(verdict: Verdict): String = when (verdict) {
    Verdict.SAFE -> stringResource(R.string.verdict_safe)
    Verdict.SUSPICIOUS -> stringResource(R.string.verdict_suspicious)
    Verdict.MALICIOUS -> stringResource(R.string.verdict_malicious)
    Verdict.CLEAN -> stringResource(R.string.verdict_clean)
    Verdict.REMEDIATED -> stringResource(R.string.verdict_remediated)
    Verdict.DEFERRED -> stringResource(R.string.verdict_deferred)
    Verdict.ERROR -> stringResource(R.string.verdict_error)
}

@Composable
private fun verdictColor(verdict: Verdict): Color = when (verdict) {
    Verdict.SAFE, Verdict.CLEAN, Verdict.REMEDIATED -> MaterialTheme.colorScheme.primary
    Verdict.SUSPICIOUS, Verdict.MALICIOUS -> Color(0xFFB26A00)
    Verdict.DEFERRED -> MaterialTheme.colorScheme.onSurfaceVariant
    Verdict.ERROR -> MaterialTheme.colorScheme.error
}

@Composable
private fun actionLabel(action: String): String = when (action) {
    "NONE" -> stringResource(R.string.action_none)
    "SLEEP" -> stringResource(R.string.action_sleep)
    "GUIDE" -> stringResource(R.string.action_guide)
    "WARN" -> stringResource(R.string.action_warn)
    "REVIEW" -> stringResource(R.string.action_review)
    "VERIFY_BASELINE" -> stringResource(R.string.action_verify_baseline)
    "INSPECT_ARTIFACT" -> stringResource(R.string.action_inspect_artifact)
    "UPDATE_REQUIRED" -> stringResource(R.string.action_update_required)
    "REVIEW_UPDATE" -> stringResource(R.string.action_review_update)
    "RULES_APPLIED" -> stringResource(R.string.action_rules_applied)
    "REVIEW_ERROR" -> stringResource(R.string.action_review_error)
    "REVIEW_ROUTING" -> stringResource(R.string.action_review_routing)
    else -> stringResource(R.string.action_review)
}

@Composable
private fun evidenceLabel(code: String): String = when (code) {
    "BASELINE_INPUT_REQUIRED" -> stringResource(R.string.evidence_baseline_input_required)
    "SIGNATURE_MATCH_LOCAL" -> stringResource(R.string.evidence_signature_match_local)
    "BASELINE_ESTABLISHED_LOCAL" -> stringResource(R.string.evidence_baseline_established_local)
    "SIGNATURE_MISMATCH" -> stringResource(R.string.evidence_signature_mismatch)
    "ARTIFACT_INPUT_REQUIRED" -> stringResource(R.string.evidence_artifact_input_required)
    "KNOWN_BAD_HASH_MATCH" -> stringResource(R.string.evidence_known_bad_hash_match)
    "INVALID_ENTROPY_MEASUREMENT" -> stringResource(R.string.evidence_invalid_entropy_measurement)
    "LOCAL_HASH_CHECK_ONLY" -> stringResource(R.string.evidence_local_hash_check_only)
    "INVALID_LINK_SYNTAX" -> stringResource(R.string.evidence_invalid_link_syntax)
    "LOCAL_DOMAIN_DENYLIST_MATCH" -> stringResource(R.string.evidence_local_domain_denylist_match)
    "URL_SYNTAX_ONLY" -> stringResource(R.string.evidence_url_syntax_only)
    "PERMISSION_CONTEXT_REQUIRED" -> stringResource(R.string.evidence_permission_context_required)
    "PERMISSION_PURPOSE_MISMATCH" -> stringResource(R.string.evidence_permission_purpose_mismatch)
    "PERMISSION_PURPOSE_LOCAL_CHECK" -> stringResource(R.string.evidence_permission_purpose_local_check)
    "SIGNED_RULE_PACK_REQUIRED" -> stringResource(R.string.evidence_signed_rule_pack_required)
    "INVALID_RULE_PACK_ENCODING" -> stringResource(R.string.evidence_invalid_rule_pack_encoding)
    "RULE_PACK_VERIFICATION_FAILED" -> stringResource(R.string.evidence_rule_pack_verification_failed)
    "RULE_PACK_VERSION_MISMATCH" -> stringResource(R.string.evidence_rule_pack_version_mismatch)
    "RULE_PACK_ALREADY_CURRENT" -> stringResource(R.string.evidence_rule_pack_already_current)
    "SIGNED_RULE_PACK_VERIFIED" -> stringResource(R.string.evidence_signed_rule_pack_verified)
    "EXPECTED_EXACTLY_ONE_OWNER" -> stringResource(R.string.evidence_expected_exactly_one_owner)
    else -> stringResource(R.string.evidence_unknown)
}
