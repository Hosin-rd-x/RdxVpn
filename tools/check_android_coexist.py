#!/usr/bin/env python3
"""Check the actual AGP merged release manifests for side-by-side installation."""
import argparse
from pathlib import Path
import xml.etree.ElementTree as ET

ANDROID = '{http://schemas.android.com/apk/res/android}'
STABLE = 'com.rdx.vpn'
BETA = 'com.rdx.vpn.beta'
NAMESPACE = 'dev.cluvex.zedsecure'
FCM = {
    f'{NAMESPACE}.push.RdxMessagingService',
    'com.google.firebase.messaging.FirebaseMessagingService',
    'com.google.firebase.iid.FirebaseInstanceIdReceiver',
}
FIREBASE_INIT = 'com.google.firebase.provider.FirebaseInitProvider'
INSTALL = 'android.permission.REQUEST_INSTALL_PACKAGES'
LAUNCHER = 'android.intent.category.LAUNCHER'


def attr(node, name):
    return node.get(ANDROID + name)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def check_manifest(path, package, beta):
    root = ET.parse(path).getroot()
    require(root.get('package') == package, f'{path}: expected package {package}; got {root.get("package")}')
    require(attr(root, 'sharedUserId') is None, f'{package}: shared UID')
    app = root.find('application')
    if app is None:
        raise SystemExit(f'{package}: application missing')
    require(attr(app, 'name') == f'{NAMESPACE}.ZedSecureApp', f'{package}: application class changed')
    require(attr(app, 'allowBackup') == 'false', f'{package}: backup unexpectedly enabled')
    require(attr(app, 'label') == '@string/app_name', f'{package}: application label')
    providers = {authority for p in app.findall('provider') for authority in (attr(p, 'authorities') or '').split(';')}
    require(f'{package}.fileprovider' in providers, f'{package}: FileProvider missing')
    require(all(p.startswith(package + '.') for p in providers), f'{package}: foreign authority {providers}')
    permissions = {attr(p, 'name') or '' for p in root.findall('permission')}
    require(all(p.startswith(package + '.') for p in permissions), f'{package}: shared custom permission {permissions}')
    uses = {attr(p, 'name') for p in root.findall('uses-permission')}
    require((INSTALL in uses) != beta, f'{package}: incorrect install permission')
    components = {attr(node, 'name'): node for node in app if node.tag in ('activity', 'activity-alias', 'receiver', 'service', 'provider')}
    main = components[f'{NAMESPACE}.MainActivity']
    require(attr(main, 'label') == '@string/app_name' and attr(main, 'exported') == 'true', f'{package}: launcher activity')
    launchers = [name for name, component in components.items() if any(attr(c, 'name') == LAUNCHER for c in component.findall('intent-filter/category'))]
    require(launchers == [f'{NAMESPACE}.MainActivity'], f'{package}: unexpected launchers {launchers}')
    filters = main.findall('intent-filter')
    if beta:
        require(all(f.find('data') is None for f in filters), f'{package}: shared data handler')
        require(all(attr(a, 'name') in ('android.intent.action.MAIN', 'android.service.quicksettings.action.QS_TILE_PREFERENCES') for f in filters for a in f.findall('action')), f'{package}: shared launcher action')
    else:
        require(any(attr(d, 'scheme') == 'zedsecure' for f in filters for d in f.findall('data')), f'{package}: stable deep links lost')
        require(any(attr(a, 'name') == 'android.intent.action.SEND' for f in filters for a in f.findall('action')), f'{package}: stable share target lost')
    for name in FCM:
        require(attr(components[name], 'enabled') == str(not beta).lower(), f'{package}: incorrect Firebase ingress: {name}')
    require((FIREBASE_INIT in components) != beta, f'{package}: incorrect Firebase initialization provider')
    metadata = {attr(node, 'name'): attr(node, 'value') for node in app.findall('meta-data')}
    for name in ('firebase_messaging_auto_init_enabled', 'firebase_messaging_notification_delegation_enabled'):
        require(metadata.get(name) == str(not beta).lower(), f'{package}: incorrect {name}')
    if beta:
        require(not any(f.find('data') is not None for node in components.values() if attr(node, 'exported') == 'true' and attr(node, 'enabled') != 'false' for f in node.findall('intent-filter')), f'{package}: exported deep-link or file handler')
        require(not any((attr(node, key) or '').startswith('com.rdx.vpn.') and not (attr(node, key) or '').startswith(package + '.') for node in (root, app, *components.values()) for key in ('permission', 'taskAffinity', 'process')), f'{package}: shared runtime identifier')
    exported = sorted(name for name, node in components.items() if attr(node, 'exported') == 'true' and attr(node, 'enabled') != 'false')
    print(f'{package}: providers={sorted(providers)}, permissions={sorted(permissions)}, exported={exported}')
    return providers, permissions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--beta', required=True, type=Path)
    parser.add_argument('--stable', required=True, type=Path)
    args = parser.parse_args()
    for beta_names, stable_names in zip(check_manifest(args.beta, BETA, True), check_manifest(args.stable, STABLE, False)):
        require(not beta_names & stable_names, f'Shared names: {beta_names & stable_names}')


if __name__ == '__main__':
    main()
