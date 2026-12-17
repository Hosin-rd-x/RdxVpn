import pathlib, unittest, subprocess, tempfile, shutil
ROOT=pathlib.Path(__file__).resolve().parents[1]
class BetaRelease(unittest.TestCase):
    def test_increment_and_validate(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'gradle.properties'
            p.write_text('zedsecure.versionName=3.8.27\nzedsecure.versionCode=95\n')
            def cmd(*args):
                return subprocess.run(['python3',str(ROOT/'tools/beta_version.py'), *args], cwd=td,capture_output=True,text=True)
            script=ROOT/'tools/beta_version.py'
            self.assertTrue(script.exists(), 'no guarded beta version bump')
            self.assertEqual(cmd('next').returncode,0)
            self.assertIn('versionName=3.8.28-beta.1\nzedsecure.versionCode=96',p.read_text())
            self.assertEqual(cmd('check','v3.8.28-beta.1').returncode,0)
            for tag in ['v3.8.28','v3.8.28-beta.2','v3.8.27']:
                self.assertNotEqual(cmd('check',tag).returncode,0)
            self.assertEqual(cmd('next').returncode,0)
            self.assertIn('versionName=3.8.28-beta.2\nzedsecure.versionCode=97',p.read_text())
    def test_android_gate(self):
        w=ROOT/'.github/workflows'
        android=(w/'android-release.yml').read_text()
        wrapper=(w/'release.yml').read_text()
        self.assertNotIn('ZedSecure-',wrapper)
        self.assertNotIn('gh release create',wrapper)
        self.assertNotIn('--tests ',android)
        for token in ('apksigner', 'aapt2','beta_version.py check', 'sha256sum','-PrdxArm64Only=true', 'check_android_coexist.py', "name='com.rdx.vpn.beta'", 'application-label-fa:'):
            self.assertIn(token,android)
        self.assertNotIn('gh release create',android)
        self.assertIn('contents: read',android)
        self.assertNotIn('--clobber',android)
        self.assertIn('rdxArm64Only',(ROOT/'app/build.gradle.kts').read_text())
    def test_subscription_beta_does_not_use_the_main_updater(self):
        app = ROOT/'app/src/main/java/dev/cluvex/zedsecure/platform/AndroidPlatform.kt'
        platform = app.read_text()
        self.assertIn('supportsAppUpdates: Boolean get() = !BuildConfig.SUBSCRIPTION_BETA_ENABLED', platform)
        self.assertIn('if (!supportsAppUpdates) return', platform.split('override fun startUpdate', 1)[1])
        shared = ROOT/'shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui'
        nudges = (shared/'update/NudgeHost.kt').read_text()
        self.assertEqual(nudges.count('if (!platform.supportsAppUpdates) return@LaunchedEffect'), 2)
        self.assertIn('if (platform.supportsAppUpdates)', (shared/'settings/SettingsScreen.kt').read_text())
    def test_subscription_beta_does_not_automatically_take_over_vpn_on_boot(self):
        settings = (ROOT/'app/src/main/java/dev/cluvex/zedsecure/data/settings/SettingsRepository.kt').read_text()
        self.assertIn('.putBoolean("auto_connect_boot", !BuildConfig.SUBSCRIPTION_BETA_ENABLED)', settings)
        self.assertIn('prefs.getBoolean("auto_connect_boot", d.autoConnectOnBoot && !BuildConfig.SUBSCRIPTION_BETA_ENABLED)', settings)
if __name__=='__main__': unittest.main()
