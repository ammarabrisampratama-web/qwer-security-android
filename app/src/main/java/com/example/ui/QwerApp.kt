package com.example.ui

import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.FolderSpecial
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.School
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.FolderSpecial
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.School
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.compose.ui.graphics.Color
import com.example.R
import com.example.ui.components.CyberMatrixGridBackground
import com.example.ui.components.RoeAuthorizationDialog
import com.example.ui.screens.AuditScreen
import com.example.ui.screens.CryptoScreen
import com.example.ui.screens.CyberAcademyScreen
import com.example.ui.screens.ReconScreen
import com.example.ui.screens.VaultScreen
import com.example.ui.theme.CarbonElevated
import com.example.ui.theme.CarbonSurface
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.ObsidianVoid
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.ui.viewmodel.QwerViewModel

const val ROUTE_AUDIT = "audit"
const val ROUTE_RECON = "recon"
const val ROUTE_CRYPTO = "crypto"
const val ROUTE_ACADEMY = "academy"
const val ROUTE_VAULT = "vault"

private data class NavDestinationItem(
    val route: String,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

private val navItems = listOf(
    NavDestinationItem(
        route = ROUTE_AUDIT,
        labelRes = R.string.nav_audit,
        selectedIcon = Icons.Filled.Security,
        unselectedIcon = Icons.Outlined.Security,
        testTag = "nav_tab_audit"
    ),
    NavDestinationItem(
        route = ROUTE_RECON,
        labelRes = R.string.nav_recon,
        selectedIcon = Icons.Filled.Dns,
        unselectedIcon = Icons.Outlined.Dns,
        testTag = "nav_tab_recon"
    ),
    NavDestinationItem(
        route = ROUTE_CRYPTO,
        labelRes = R.string.nav_crypto,
        selectedIcon = Icons.Filled.Key,
        unselectedIcon = Icons.Outlined.Key,
        testTag = "nav_tab_crypto"
    ),
    NavDestinationItem(
        route = ROUTE_ACADEMY,
        labelRes = R.string.nav_academy,
        selectedIcon = Icons.Filled.School,
        unselectedIcon = Icons.Outlined.School,
        testTag = "nav_tab_academy"
    ),
    NavDestinationItem(
        route = ROUTE_VAULT,
        labelRes = R.string.nav_vault,
        selectedIcon = Icons.Filled.FolderSpecial,
        unselectedIcon = Icons.Outlined.FolderSpecial,
        testTag = "nav_tab_vault"
    )
)

@Composable
fun QwerApp(
    viewModel: QwerViewModel = viewModel()
) {
    val navController = rememberNavController()
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentDestination = navBackStackEntry?.destination
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }

    val isRoeConfirmed by viewModel.isRoeConfirmed.collectAsStateWithLifecycle()
    val customTargets by viewModel.customTargets.collectAsStateWithLifecycle()
    val showRoeDialog by viewModel.showRoeDialog.collectAsStateWithLifecycle()
    val targetInput by viewModel.targetInput.collectAsStateWithLifecycle()
    val webAuditState by viewModel.webAuditState.collectAsStateWithLifecycle()
    val apiPathInput by viewModel.apiPathInput.collectAsStateWithLifecycle()
    val apiMethod by viewModel.apiMethod.collectAsStateWithLifecycle()
    val apiProbeState by viewModel.apiProbeState.collectAsStateWithLifecycle()

    val reconDomainInput by viewModel.reconDomainInput.collectAsStateWithLifecycle()
    val dnsReconState by viewModel.dnsReconState.collectAsStateWithLifecycle()
    val ctSubdomainState by viewModel.ctSubdomainState.collectAsStateWithLifecycle()
    val rdapState by viewModel.rdapState.collectAsStateWithLifecycle()
    val portScanState by viewModel.portScanState.collectAsStateWithLifecycle()
    val savedReports by viewModel.savedReports.collectAsStateWithLifecycle()
    val telemetryLogs by viewModel.telemetryLogs.collectAsStateWithLifecycle()

    val cryptoSubTab by viewModel.cryptoSubTab.collectAsStateWithLifecycle()
    val jwtInput by viewModel.jwtInput.collectAsStateWithLifecycle()
    val jwtAuditResult by viewModel.jwtAuditResult.collectAsStateWithLifecycle()
    val hashInput by viewModel.hashInput.collectAsStateWithLifecycle()
    val hmacSecret by viewModel.hmacSecret.collectAsStateWithLifecycle()
    val hashOutput by viewModel.hashOutput.collectAsStateWithLifecycle()
    val passwordInput by viewModel.passwordInput.collectAsStateWithLifecycle()
    val passwordAudit by viewModel.passwordAudit.collectAsStateWithLifecycle()
    val codecMode by viewModel.codecMode.collectAsStateWithLifecycle()
    val codecInput by viewModel.codecInput.collectAsStateWithLifecycle()
    val codecOutput by viewModel.codecOutput.collectAsStateWithLifecycle()

    val selectedEducationLevel by viewModel.selectedEducationLevel.collectAsStateWithLifecycle()
    val educationModule by viewModel.educationModule.collectAsStateWithLifecycle()
    val phishingUrlInput by viewModel.phishingUrlInput.collectAsStateWithLifecycle()
    val phishingAnalysis by viewModel.phishingAnalysis.collectAsStateWithLifecycle()
    val solvedCtfIds by viewModel.solvedCtfIds.collectAsStateWithLifecycle()
    val checkedHygieneIds by viewModel.checkedHygieneIds.collectAsStateWithLifecycle()
    val academyXp by viewModel.academyXp.collectAsStateWithLifecycle()

    LaunchedEffect(Unit) {
        viewModel.snackbarEvents.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    val shareText: (String) -> Unit = { content ->
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Ringkasan Eksekutif Keamanan QWER")
            putExtra(Intent.EXTRA_TEXT, content)
        }
        context.startActivity(Intent.createChooser(intent, "Bagikan Laporan Audit QWER"))
    }

    val navigateTo: (String) -> Unit = { route ->
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(ObsidianVoid)
    ) {
        val useRail = maxWidth >= 600.dp

        CyberMatrixGridBackground(modifier = Modifier.fillMaxSize())

        Scaffold(
            containerColor = Color.Transparent,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            bottomBar = {
                if (!useRail) {
                    NavigationBar(
                        containerColor = CarbonSurface,
                        contentColor = TextPrimary
                    ) {
                        navItems.forEach { item ->
                            val selected = currentDestination?.hierarchy?.any { it.route == item.route } == true
                            NavigationBarItem(
                                selected = selected,
                                onClick = { navigateTo(item.route) },
                                icon = {
                                    NavItemIcon(
                                        item = item,
                                        selected = selected,
                                        vaultCount = savedReports.size
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(item.labelRes),
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis,
                                        style = androidx.compose.material3.MaterialTheme.typography.labelSmall
                                    )
                                },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = CyberEmerald,
                                    selectedTextColor = CyberEmerald,
                                    indicatorColor = CarbonElevated,
                                    unselectedIconColor = TextSecondary,
                                    unselectedTextColor = TextSecondary
                                ),
                                modifier = Modifier.testTag(item.testTag)
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useRail) {
                    NavigationRail(
                        containerColor = CarbonSurface,
                        contentColor = TextPrimary,
                        modifier = Modifier.fillMaxHeight()
                    ) {
                        navItems.forEach { item ->
                            val selected = currentDestination?.hierarchy?.any { it.route == item.route } == true
                            NavigationRailItem(
                                selected = selected,
                                onClick = { navigateTo(item.route) },
                                icon = {
                                    NavItemIcon(
                                        item = item,
                                        selected = selected,
                                        vaultCount = savedReports.size
                                    )
                                },
                                label = { Text(stringResource(item.labelRes)) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = CyberEmerald,
                                    selectedTextColor = CyberEmerald,
                                    indicatorColor = CarbonElevated,
                                    unselectedIconColor = TextSecondary,
                                    unselectedTextColor = TextSecondary
                                ),
                                modifier = Modifier.testTag(item.testTag)
                            )
                        }
                    }
                }

                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.TopCenter
                ) {
                    NavHost(
                        navController = navController,
                        startDestination = ROUTE_AUDIT,
                        modifier = Modifier
                            .fillMaxSize()
                            .widthIn(max = 760.dp)
                    ) {
                        composable(ROUTE_AUDIT) {
                            AuditScreen(
                                targetInput = targetInput,
                                customTargets = customTargets,
                                isRoeConfirmed = isRoeConfirmed,
                                auditState = webAuditState,
                                telemetryLogs = telemetryLogs,
                                apiPath = apiPathInput,
                                apiMethod = apiMethod,
                                apiProbeState = apiProbeState,
                                onTargetChanged = viewModel::updateTargetInput,
                                onSaveCustomPreset = viewModel::saveCurrentTargetAsCustomPreset,
                                onRemoveCustomPreset = viewModel::removeCustomPreset,
                                onRunAudit = viewModel::runWebAudit,
                                onToggleRoe = {
                                    if (isRoeConfirmed) {
                                        viewModel.revokeRoeAuthorization()
                                    } else {
                                        viewModel.openRoeDialog()
                                    }
                                },
                                onSaveToVault = viewModel::saveCurrentWebAudit,
                                onShareReport = { res -> shareText(viewModel.formatWebAuditReport(res)) },
                                onApiPathChanged = viewModel::updateApiPathInput,
                                onApiMethodSelected = viewModel::selectApiMethod,
                                onRunApiProbe = viewModel::runApiProbe,
                                academyXp = academyXp,
                                rankTitle = viewModel.rankForXp(academyXp),
                                onOpenAcademy = { navigateTo(ROUTE_ACADEMY) },
                                onCopied = viewModel::notifyCopied
                            )
                        }
                        composable(ROUTE_RECON) {
                            ReconScreen(
                                domainInput = reconDomainInput,
                                dnsState = dnsReconState,
                                ctState = ctSubdomainState,
                                rdapState = rdapState,
                                portState = portScanState,
                                telemetryLogs = telemetryLogs,
                                onDomainChanged = viewModel::updateReconDomainInput,
                                onRunDnsRecon = { viewModel.runDnsRecon() },
                                onRunCtDiscovery = viewModel::runCtSubdomainDiscovery,
                                onRunRdapLookup = viewModel::runRdapLookup,
                                onRunPortProbe = viewModel::runPortProbe,
                                onSaveReconToVault = viewModel::saveCurrentReconToVault,
                                onCopied = viewModel::notifyCopied
                            )
                        }
                        composable(ROUTE_CRYPTO) {
                            CryptoScreen(
                                activeSubTab = cryptoSubTab,
                                jwtInput = jwtInput,
                                jwtAudit = jwtAuditResult,
                                hashInput = hashInput,
                                hmacSecret = hmacSecret,
                                hashOutput = hashOutput,
                                passwordInput = passwordInput,
                                passwordAudit = passwordAudit,
                                codecMode = codecMode,
                                codecInput = codecInput,
                                codecOutput = codecOutput,
                                onSelectSubTab = viewModel::selectCryptoSubTab,
                                onJwtChanged = viewModel::updateJwtInput,
                                onHashInputsChanged = viewModel::updateHashInputs,
                                onPasswordChanged = viewModel::updatePasswordInput,
                                onGeneratePassword = viewModel::generateRandomSecurePassword,
                                onSelectCodecMode = viewModel::selectCodecMode,
                                onCodecInputChanged = viewModel::updateCodecInput,
                                onEncodeCodec = viewModel::encodeCodecInput,
                                onDecodeCodec = viewModel::decodeCodecInput,
                                onCopied = viewModel::notifyCopied
                            )
                        }
                        composable(ROUTE_ACADEMY) {
                            CyberAcademyScreen(
                                selectedLevel = selectedEducationLevel,
                                educationModule = educationModule,
                                phishingUrlInput = phishingUrlInput,
                                phishingAnalysis = phishingAnalysis,
                                ctfMissions = viewModel.ctfMissions,
                                solvedCtfIds = solvedCtfIds,
                                academyXp = academyXp,
                                rankTitle = viewModel.rankForXp(academyXp),
                                glossaryTerms = viewModel.glossaryTerms,
                                hygieneChecklist = viewModel.hygieneChecklist,
                                checkedHygieneIds = checkedHygieneIds,
                                onSelectLevel = viewModel::selectEducationLevel,
                                onPhishingUrlChanged = viewModel::updatePhishingUrlInput,
                                onRunPhishingCheck = viewModel::runPhishingAnalysis,
                                onSubmitCtf = viewModel::submitCtfAnswer,
                                onToggleHygiene = viewModel::toggleHygieneItem,
                                onCopied = viewModel::notifyCopied
                            )
                        }
                        composable(ROUTE_VAULT) {
                            VaultScreen(
                                reports = savedReports,
                                onDeleteReport = viewModel::deleteVaultReport,
                                onClearVault = viewModel::clearVault,
                                onShareMarkdown = shareText,
                                onCopied = viewModel::notifyCopied
                            )
                        }
                    }
                }
            }
        }
    }

    if (showRoeDialog) {
        RoeAuthorizationDialog(
            onConfirm = viewModel::confirmRoeAuthorization,
            onDismiss = viewModel::dismissRoeDialog
        )
    }
}

@Composable
private fun NavItemIcon(
    item: NavDestinationItem,
    selected: Boolean,
    vaultCount: Int
) {
    val icon = if (selected) item.selectedIcon else item.unselectedIcon
    val label = stringResource(item.labelRes)
    if (item.route == ROUTE_VAULT && vaultCount > 0) {
        BadgedBox(
            badge = {
                Badge(
                    containerColor = CyberEmerald,
                    contentColor = ObsidianVoid
                ) {
                    Text(vaultCount.toString())
                }
            }
        ) {
            Icon(imageVector = icon, contentDescription = label)
        }
    } else {
        Icon(imageVector = icon, contentDescription = label)
    }
}
