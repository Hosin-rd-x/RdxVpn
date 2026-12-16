"""Increment the Android beta identity or validate a tag. No remote writes."""
from pathlib import Path
import re
import sys


def main(args):
    path = Path('gradle.properties')
    source = path.read_text()
    def field(key):
        values = re.findall(r'^zedsecure\.version' + key + r'=(.+)$', source, re.M)
        if len(values) != 1:
            raise SystemExit('Expected exactly one ' + key)
        return values[0]
    name, code = field('Name'), field('Code')
    parsed = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:-beta\.([1-9]\d*))?', name)
    if not parsed or not code.isdecimal() or not 0 < int(code) <= 2100000000:
        raise SystemExit('Invalid version')
    major, minor, patch, beta = parsed.groups()
    if args == ['next'] and int(code) < 2100000000:
        patch = int(patch) if beta else int(patch) + 1
        new_name = f'{major}.{minor}.{patch}-beta.{int(beta or 0)+1}'
        path.write_text(source.replace('zedsecure.versionName='+name, 'zedsecure.versionName='+new_name)
                        .replace('zedsecure.versionCode='+code, 'zedsecure.versionCode='+str(int(code)+1)))
        print(new_name, int(code)+1)
    elif beta and args == ['check', 'v'+name]:
        print('name='+name)
        print('code='+code)
    else:
        raise SystemExit('Expected next or check vX.Y.Z-beta.N matching gradle.properties')


if __name__ == '__main__':
    main(sys.argv[1:])
