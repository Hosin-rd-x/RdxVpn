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
        for token in ('--prerelease','--latest=false','apksigner','rdx-version-code:', 'aapt2','beta_version.py check', 'sha256sum','-PrdxArm64Only=true'):
            self.assertIn(token,android)
        self.assertNotIn('--clobber',android)
        self.assertIn('rdxArm64Only',(ROOT/'app/build.gradle.kts').read_text())
if __name__=='__main__': unittest.main()
