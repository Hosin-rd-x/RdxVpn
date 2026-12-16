package dev.cluvex.zedsecure

import android.app.Application
import android.content.Context
import android.content.res.Configuration
import coil3.ImageLoader
import coil3.PlatformContext
import coil3.SingletonImageLoader
import coil3.svg.SvgDecoder
import dev.cluvex.zedsecure.core.XrayController
import dev.cluvex.zedsecure.core.platform.LocaleManager
import dev.cluvex.zedsecure.data.settings.SettingsRepository
import dev.cluvex.zedsecure.di.AppContainer
import dev.cluvex.zedsecure.push.FcmRegistrar

class ZedSecureApp : Application(), SingletonImageLoader.Factory {
    internal val entitlement by lazy {
        if (BuildConfig.SUBSCRIPTION_BETA_ENABLED) dev.cluvex.zedsecure.entitlement.AndroidEntitlement(this) else null
    }

    lateinit var container: AppContainer
        private set

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(LocaleManager.wrap(base, SettingsRepository.readLanguageTag(base)))
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        LocaleManager.reassert(SettingsRepository.readLanguageTag(this))
    }

    override fun onCreate() {
        super.onCreate()

        if (BuildConfig.SUBSCRIPTION_BETA_ENABLED) {
            runCatching { FcmRegistrar.disableInheritedDelegation(this) }
            // Remove platform IKE profiles inherited from a non-subscription build.
            dev.cluvex.zedsecure.core.Ikev2Controller.stop(this)
        }
        container = AppContainer(this)

        if (!BuildConfig.SUBSCRIPTION_BETA_ENABLED) {
            runCatching { FcmRegistrar.restoreDelegationAfterBeta(this) }
            // FCM token sync: best-effort, background-only, never blocks startup.
            runCatching { FcmRegistrar.sync(this, container.settingsRepository) }
        }

        XrayController.warmUp(this)
    }

    override fun newImageLoader(context: PlatformContext): ImageLoader =
        ImageLoader.Builder(context)
            .components { add(SvgDecoder.Factory()) }
            .build()
}
