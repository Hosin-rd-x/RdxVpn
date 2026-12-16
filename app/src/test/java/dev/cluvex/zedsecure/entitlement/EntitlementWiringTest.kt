package dev.cluvex.zedsecure.entitlement

import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Test

/** Architectural backstop: VPN ingress must check the same lease, not just hide UI. */
class EntitlementWiringTest {
    private val app = sequenceOf(File("app/src/main/java"), File("src/main/java")).first { it.isDirectory }

    @Test fun everyServiceStartChecksTheSharedLease() {
        for (service in listOf("ZedVpnService", "FoxyVpnService", "SstpVpnService")) {
            val source = app.walkTopDown().first { it.name == "$service.kt" }.readText()
            val ingress = source.substringAfter("override fun onStartCommand").substringBefore("private fun")
            assertTrue(service, "AndroidEntitlement.allowed(this)" in ingress)
            assertTrue(service, "observeLoss" in source)
        }
    }

    @Test fun lockedActivityDoesNotComposeNavigation() {
        val source = app.walkTopDown().first { it.name == "MainActivity.kt" }.readText()
        assertTrue(source.indexOf("EntitlementPaywall(") in 0 until source.indexOf("MainScaffold("))
        assertTrue("return@ZedSecureTheme" in source)
    }

    @Test fun subscriptionBetaDisablesFirebaseDeliveryBeforeAppCallbacks() {
        val manifest = File(app.parentFile, "AndroidManifest.xml").readText()
        val build = app.resolve("../../../build.gradle.kts").normalize().readText()
        for (component in listOf(
            ".push.RdxMessagingService",
            "com.google.firebase.messaging.FirebaseMessagingService",
            "com.google.firebase.iid.FirebaseInstanceIdReceiver",
        )) {
            val tag = manifest.substringAfter("android:name=\"$component\"", "").substringBefore('>')
            assertTrue(component, "android:enabled=\"\${rdxFirebaseMessagingEnabled}\"" in tag)
        }
        for (key in listOf("firebase_messaging_auto_init_enabled", "firebase_messaging_notification_delegation_enabled")) {
            val tag = manifest.substringAfter("android:name=\"$key\"", "").substringBefore('>')
            assertTrue(key, "android:value=\"\${rdxFirebaseMessagingEnabled}\"" in tag)
        }
        assertTrue("manifestPlaceholders[\"rdxFirebaseMessagingEnabled\"] = (!subscriptionBetaEnabled).toString()" in build)
    }

    @Test fun subscriptionBetaClearsDelegationInheritedFromProduction() {
        val application = app.walkTopDown().first { it.name == "ZedSecureApp.kt" }.readText()
        val registrar = app.walkTopDown().first { it.name == "FcmRegistrar.kt" }.readText()
        val manifest = File(app.parentFile, "AndroidManifest.xml").readText()
        val migration = manifest.substringAfter("android:name=\".entitlement.BetaUpgradeReceiver\"", "")
            .substringBefore("</receiver>")
        assertTrue("Run beta migration on in-place upgrades", "android.intent.action.MY_PACKAGE_REPLACED" in migration)
        assertTrue("FcmRegistrar.disableInheritedDelegation(this)" in application)
        assertTrue("manager.notificationDelegate = null" in registrar)
        assertTrue("FcmRegistrar.restoreDelegationAfterBeta(this)" in application)
    }

    @Test fun subscriptionBetaCannotProvisionOrStartPlatformIkev2() {
        val source = app.walkTopDown().first { it.name == "Ikev2Controller.kt" }.readText()
        val provision = source.substringAfter("fun provision(context").substringBefore("private fun provisionOne")
        val start = source.substringAfter("fun startProvisioned(").substringBefore("private fun awaitConnected")
        for (ingress in listOf(provision, start)) {
            assertTrue("BuildConfig.SUBSCRIPTION_BETA_ENABLED" in ingress.substringBefore("getSystemService"))
            assertTrue("R.string.ikev2_subscription_beta_unavailable" in ingress.substringBefore("getSystemService"))
        }
    }
}
