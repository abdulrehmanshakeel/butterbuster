package com.butterbuster.browser

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import org.mozilla.geckoview.GeckoRuntime
import org.mozilla.geckoview.GeckoSession
import org.mozilla.geckoview.GeckoView
import uniffi.butterbuster_ffi.FfiRoutingMode

private val NavyBg = Color(0xFF0B1220)
private val SurfaceBg = Color(0xFF111827)
private val ElevatedBg = Color(0xFF1F2937)
private val ButterGold = Color(0xFFF59E0B)
private val AlertRed = Color(0xFFEF4444)

private data class TabState(
    val id: Long,
    var title: String,
    var url: String,
    val session: GeckoSession,
)

class MainActivity : ComponentActivity() {
    private lateinit var runtime: GeckoRuntime
    private var systemDnsShield = false
    private val tabs = mutableStateListOf<TabState>()
    private var nextTabId = 1L

    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
            if (res.resultCode == RESULT_OK) startVpnService()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val proxyAddr = CoreBridge.startProxy()
        runtime = PrivacyGeckoEngine.ensureRuntime(this, proxyAddr)
        val initialUri = extractViewUrl(intent) ?: "https://duckduckgo.com"
        openNewTab(initialUri)
        requestVpnPermissionAndStart()

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    background = NavyBg,
                    surface = SurfaceBg,
                    primary = ButterGold,
                    error = AlertRed,
                )
            ) {
                ButterBusterMobileApp(
                    tabs = tabs,
                    onOpenTab = { url -> openNewTab(url) },
                    onCloseTab = { idx -> closeTab(idx) },
                    onShredAll = {
                        tabs.forEach { it.session.close() }
                        tabs.clear()
                        CoreBridge.shredState()
                        openNewTab("https://duckduckgo.com")
                    },
                    onToggleSystemDns = { enabled ->
                        systemDnsShield = enabled
                        requestVpnPermissionAndStart()
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        extractViewUrl(intent)?.let { url -> openNewTab(url) }
    }

    private fun openNewTab(url: String): Int {
        val clean = CoreBridge.sanitizeUrl(url)
        val s = PrivacyGeckoEngine.newEphemeralSession(runtime).apply { loadUri(clean) }
        tabs.add(TabState(nextTabId++, clean, clean, s))
        return tabs.lastIndex
    }

    private fun closeTab(index: Int) {
        if (index !in tabs.indices) return
        tabs[index].session.close()
        tabs.removeAt(index)
        if (tabs.isEmpty()) openNewTab("https://duckduckgo.com")
    }

    private fun extractViewUrl(intent: Intent?): String? {
        if (intent?.action != Intent.ACTION_VIEW) return null
        val raw = intent.dataString ?: return null
        return CoreBridge.sanitizeUrl(raw)
    }

    private fun requestVpnPermissionAndStart() {
        val prep = VpnService.prepare(this)
        if (prep != null) vpnConsentLauncher.launch(prep) else startVpnService()
    }

    private fun startVpnService() {
        val svcIntent = Intent(this, ButterBusterVpnService::class.java)
            .setAction(ButterBusterVpnService.ACTION_START)
            .putExtra(ButterBusterVpnService.EXTRA_SYSTEM_DNS_SHIELD, systemDnsShield)
        startService(svcIntent)
    }

    override fun onDestroy() {
        tabs.forEach { it.session.close() }
        tabs.clear()
        CoreBridge.shredState()
        CoreBridge.stopProxy()
        super.onDestroy()
    }
}

@Composable
private fun ButterBusterMobileApp(
    tabs: List<TabState>,
    onOpenTab: (String) -> Int,
    onCloseTab: (Int) -> Unit,
    onShredAll: () -> Unit,
    onToggleSystemDns: (Boolean) -> Unit,
) {
    var showOnboarding by remember { mutableStateOf(true) }
    var onboardingPage by remember { mutableIntStateOf(0) }
    var activeIdx by remember { mutableIntStateOf(0) }
    var showTabGrid by remember { mutableStateOf(false) }
    var showShieldSheet by remember { mutableStateOf(false) }
    var sysDns by remember { mutableStateOf(false) }
    var blockedCount by remember { mutableLongStateOf(CoreBridge.stats().totalBlocked.toLong()) }

    val safeIdx = activeIdx.coerceIn(0, (tabs.size - 1).coerceAtLeast(0))
    val currentTab = tabs.getOrNull(safeIdx)
    var urlInput by remember(currentTab?.id) { mutableStateOf(currentTab?.url ?: "https://duckduckgo.com") }

    if (showOnboarding) {
        OnboardingOverlay(
            page = onboardingPage,
            onNext = { if (onboardingPage < 2) onboardingPage++ else showOnboarding = false },
            onSkip = { showOnboarding = false },
        )
        return
    }

    Surface(modifier = Modifier.fillMaxSize().background(NavyBg)) {
        Column(modifier = Modifier.fillMaxSize()) {
            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                if (currentTab != null && !showTabGrid) {
                    AndroidView(
                        factory = { ctx -> GeckoView(ctx).apply { setSession(currentTab.session) } },
                        update = { view -> if (view.session !== currentTab.session) view.setSession(currentTab.session) },
                        modifier = Modifier.fillMaxSize(),
                    )
                }

                if (showTabGrid) {
                    TabSwitcherGrid(
                        tabs = tabs,
                        activeIndex = safeIdx,
                        onSelect = { idx -> activeIdx = idx; showTabGrid = false },
                        onClose = { idx ->
                            onCloseTab(idx)
                            if (activeIdx >= tabs.size) activeIdx = (tabs.size - 1).coerceAtLeast(0)
                        },
                        onNewTab = {
                            activeIdx = onOpenTab("https://duckduckgo.com")
                            showTabGrid = false
                        },
                        onShredAll = {
                            onShredAll()
                            activeIdx = 0
                            blockedCount = 0L
                            showTabGrid = false
                        },
                    )
                }

                if (showShieldSheet) {
                    ButterShieldSheet(
                        blockedCount = blockedCount,
                        sysDns = sysDns,
                        onFastMode = { CoreBridge.setRoutingMode(FfiRoutingMode.FastEncrypted) },
                        onRotate = { CoreBridge.rotateCircuit() },
                        onToggleSysDns = {
                            sysDns = !sysDns
                            onToggleSystemDns(sysDns)
                        },
                        onShred = {
                            onShredAll()
                            activeIdx = 0
                            blockedCount = 0L
                            showShieldSheet = false
                        },
                        onDismiss = { showShieldSheet = false },
                    )
                }
            }

            // One-handed bottom toolbar
            Column(modifier = Modifier.fillMaxWidth().background(SurfaceBg).padding(8.dp)) {
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { urlInput = it },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                    keyboardActions = KeyboardActions(onGo = {
                        val clean = CoreBridge.sanitizeUrl(urlInput.trim())
                        urlInput = clean
                        currentTab?.let {
                            it.url = clean
                            it.session.loadUri(clean)
                        }
                        blockedCount = CoreBridge.stats().totalBlocked.toLong()
                    }),
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedButton(onClick = { currentTab?.session?.goBack() }, contentPadding = PaddingValues(horizontal = 10.dp)) { Text("<") }
                    OutlinedButton(onClick = { currentTab?.session?.goForward() }, contentPadding = PaddingValues(horizontal = 10.dp)) { Text(">") }
                    OutlinedButton(onClick = { showTabGrid = !showTabGrid; showShieldSheet = false }, contentPadding = PaddingValues(horizontal = 12.dp)) {
                        Text("Tabs (${tabs.size})")
                    }
                    Button(
                        onClick = {
                            blockedCount = CoreBridge.stats().totalBlocked.toLong()
                            showShieldSheet = !showShieldSheet
                            showTabGrid = false
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = ButterGold, contentColor = NavyBg),
                        contentPadding = PaddingValues(horizontal = 12.dp),
                    ) { Text("Shield $blockedCount") }
                    OutlinedButton(onClick = { showOnboarding = true; onboardingPage = 0 }, contentPadding = PaddingValues(horizontal = 10.dp)) { Text("...") }
                }
            }
        }
    }
}

@Composable
private fun OnboardingOverlay(page: Int, onNext: () -> Unit, onSkip: () -> Unit) {
    val slides = listOf(
        "Zero Telemetry, Zero Disk" to "Every tab runs in RAM-only isolation and shreds history & cookies on exit.",
        "Fail-Closed DoH & IPv6 Guard" to "butterbuster-core blocks ads/trackers before DNS and drops IPv6 leaks.",
        "One-Tap Shred" to "Tap Shield -> Shred anytime to wipe circuits, cache, and all tabs instantly.",
    )
    val (title, body) = slides[page]
    Surface(modifier = Modifier.fillMaxSize().background(NavyBg)) {
        Column(
            modifier = Modifier.fillMaxSize().padding(28.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("ButterBuster (${page + 1}/3)", color = ButterGold, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(12.dp))
            Text(title, style = MaterialTheme.typography.headlineSmall, color = Color.White)
            Spacer(Modifier.height(8.dp))
            Text(body, color = Color(0xFF9CA3AF))
            Spacer(Modifier.height(24.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(onClick = onSkip) { Text("Skip") }
                Button(onClick = onNext, colors = ButtonDefaults.buttonColors(containerColor = ButterGold, contentColor = NavyBg)) {
                    Text(if (page < 2) "Next" else "Start")
                }
            }
        }
    }
}

@Composable
private fun TabSwitcherGrid(
    tabs: List<TabState>,
    activeIndex: Int,
    onSelect: (Int) -> Unit,
    onClose: (Int) -> Unit,
    onNewTab: () -> Unit,
    onShredAll: () -> Unit,
) {
    Column(modifier = Modifier.fillMaxSize().background(NavyBg).padding(12.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Button(onClick = onNewTab, colors = ButtonDefaults.buttonColors(containerColor = ButterGold, contentColor = NavyBg)) { Text("+ New Tab") }
            Button(onClick = onShredAll, colors = ButtonDefaults.buttonColors(containerColor = AlertRed)) { Text("Shred All Tabs") }
        }
        Spacer(Modifier.height(10.dp))
        LazyVerticalGrid(columns = GridCells.Fixed(2), verticalArrangement = Arrangement.spacedBy(8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            itemsIndexed(tabs) { idx, tab ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = if (idx == activeIndex) ElevatedBg else SurfaceBg),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().clickable { onSelect(idx) },
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text(tab.url, maxLines = 2, overflow = TextOverflow.Ellipsis, color = Color.White)
                        Spacer(Modifier.height(6.dp))
                        OutlinedButton(onClick = { onClose(idx) }, contentPadding = PaddingValues(horizontal = 8.dp)) { Text("Close") }
                    }
                }
            }
        }
    }
}

@Composable
private fun ButterShieldSheet(
    blockedCount: Long,
    sysDns: Boolean,
    onFastMode: () -> Unit,
    onRotate: () -> Unit,
    onToggleSysDns: () -> Unit,
    onShred: () -> Unit,
    onDismiss: () -> Unit,
) {
    Box(modifier = Modifier.fillMaxSize().background(Color(0x99000000)).clickable { onDismiss() }, contentAlignment = Alignment.BottomCenter) {
        Card(
            colors = CardDefaults.cardColors(containerColor = SurfaceBg),
            modifier = Modifier.fillMaxWidth().padding(12.dp).clickable(enabled = false) {},
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("ButterShield · $blockedCount blocked", color = ButterGold, fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onFastMode) { Text("Fast") }
                    Button(onClick = onRotate) { Text("Rotate") }
                    Button(onClick = onToggleSysDns) { Text(if (sysDns) "DNS:All" else "DNS:App") }
                }
                Button(onClick = onShred, colors = ButtonDefaults.buttonColors(containerColor = AlertRed), modifier = Modifier.fillMaxWidth()) {
                    Text("Shred Session")
                }
            }
        }
    }
}
