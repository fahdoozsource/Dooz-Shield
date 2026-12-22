package com.dooz.shield.ui

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.dooz.shield.common.AppPermissionScan
import com.dooz.shield.common.SecurityScanResult
import com.dooz.shield.security.SecurityReviewRepository
import com.dooz.shield.security.ShieldBrainClient
import com.dooz.shield.security.ShieldBrainThreat
import com.dooz.shield.security.ShieldUpdateChecker
import com.dooz.shield.security.ShieldUpdateSnapshot
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class ShieldViewModel @Inject constructor(
    private val repository: SecurityReviewRepository,
    private val updateChecker: ShieldUpdateChecker,
    private val shieldBrainClient: ShieldBrainClient,
) : ViewModel() {
    private val _results = MutableStateFlow<List<SecurityScanResult>>(emptyList())
    val results: StateFlow<List<SecurityScanResult>> = _results

    private val _appScan = MutableStateFlow<AppPermissionScan?>(null)
    val appScan: StateFlow<AppPermissionScan?> = _appScan

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy

    private val _error = MutableStateFlow(false)
    val error: StateFlow<Boolean> = _error

    private val _update = MutableStateFlow(ShieldUpdateSnapshot())
    val update: StateFlow<ShieldUpdateSnapshot> = _update

    private val _threats = MutableStateFlow<List<ShieldBrainThreat>>(emptyList())
    val threats: StateFlow<List<ShieldBrainThreat>> = _threats

    @Volatile
    private var configuredBaseUrl: String = ""

    init {
        viewModelScope.launch {
            while (true) {
                val baseUrl = configuredBaseUrl
                if (baseUrl.isNotBlank()) {
                    try {
                        _update.value = updateChecker.check(baseUrl)
                    } catch (error: CancellationException) {
                        throw error
                    } catch (_: Exception) {
                        // Update checks are best-effort and silent offline.
                    }
                    // Refresh status/rules and the localized threat table daily.
                    refreshThreats(baseUrl)
                }
                delay(ShieldUpdateChecker.ONE_DAY_MS)
            }
        }
    }

    /** Remember only the user-entered endpoint; never persist an app key. */
    fun configureServer(baseUrl: String) {
        configuredBaseUrl = baseUrl.trim().trimEnd('/')
    }

    fun dismissUpdate() {
        viewModelScope.launch {
            try {
                _update.value = updateChecker.dismiss()
            } catch (_: Exception) {
                // A failed preference write must not interrupt the UI.
            }
        }
    }

    fun refreshThreats(baseUrl: String = configuredBaseUrl) {
        val target = baseUrl.trim().trimEnd('/')
        if (target.isEmpty()) {
            _threats.value = emptyList()
            return
        }
        viewModelScope.launch {
            try {
                // Status triggers the server's 24-hour research/rules refresh;
                // threats are fetched separately for the localized table.
                shieldBrainClient.fetchStatus(target, null)
                _threats.value = shieldBrainClient.fetchThreats(target, null)
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                _threats.value = emptyList()
            }
        }
    }

    /** Explicitly refresh update metadata for the configured user endpoint. */
    fun refreshServerMetadata(baseUrl: String = configuredBaseUrl) {
        val target = baseUrl.trim().trimEnd('/')
        if (target.isEmpty()) return
        viewModelScope.launch {
            try {
                _update.value = updateChecker.check(target)
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                // A failed update request must not interrupt the UI.
            }
        }
        refreshThreats(target)
    }

    fun checkLink(value: String, inspectNetwork: Boolean = false) {
        val url = value.trim()
        if (url.isBlank()) return
        runScan {
            val result = repository.checkLink(url, inspectNetwork)
            _results.update { current -> (listOf(result) + current).take(50) }
        }
    }

    fun scanApk(uri: Uri) {
        runScan {
            val result = repository.scanApk(uri)
            _results.update { current -> (listOf(result) + current).take(50) }
        }
    }

    fun checkLinkExternal(
        value: String,
        apiKey: String,
        allowExternalUpload: Boolean,
    ) {
        val url = value.trim()
        if (url.isBlank()) return
        runScan {
            val result = repository.checkLinkExternal(url, apiKey, allowExternalUpload)
            _results.update { current -> (listOf(result) + current).take(50) }
        }
    }

    fun scanApkExternal(
        uri: Uri,
        apiKey: String,
        allowExternalUpload: Boolean,
    ) {
        runScan {
            val result = repository.scanApkExternal(uri, apiKey, allowExternalUpload)
            _results.update { current -> (listOf(result) + current).take(50) }
        }
    }

    fun checkLinkServer(
        value: String,
        baseUrl: String,
        appKey: String?,
        probe: Boolean,
        consent: Boolean,
    ) {
        val url = value.trim()
        if (url.isBlank() || baseUrl.isBlank()) return
        runScan {
            val result = repository.checkLinkServer(url, baseUrl, appKey, probe, consent)
            _results.update { current -> (listOf(result) + current).take(50) }
        }
    }

    fun scanApkServer(
        uri: Uri,
        baseUrl: String,
        appKey: String?,
    ) {
        if (baseUrl.isBlank()) return
        runScan {
            val result = repository.scanApkServer(uri, baseUrl, appKey)
            _results.update { current -> (listOf(result) + current).take(50) }
        }
    }

    fun refreshAppRisks() {
        runScan {
            _appScan.value = repository.scanInstalledApps()
        }
    }

    fun openAppSettings(packageName: String) {
        try {
            repository.openAppSettings(packageName)
        } catch (_: Exception) {
            _error.value = true
        }
    }

    private fun runScan(block: suspend () -> Unit) {
        if (!_busy.compareAndSet(false, true)) return
        _error.value = false
        viewModelScope.launch {
            try {
                block()
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                _error.value = true
            } finally {
                _busy.value = false
            }
        }
    }
}
