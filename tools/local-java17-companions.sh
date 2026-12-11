#!/usr/bin/env bash
# Rehearse the published Java 17 source chain without deploying or using ~/.m2.
set -euo pipefail
if [[ $# != 5 ]]; then
  echo 'Usage: bash tools/local-java17-companions.sh ULTIMATE_GIT UC_GIT OAUTH2_GIT STAGED_MAVEN_CACHE NEW_OUTPUT_DIR' >&2
  exit 2
fi
: "${JAVA_HOME:?Set JAVA_HOME to JDK 17}"
maven=${MAVEN:-mvn}
u="$1" uc="$2" oauth="$3" seed="$4" dest="$5"
ult_ref=57e7037bc5c7a8c2db3bacbd072ea113d028afa9
uc_ref=11adc7874350beea9dd95883df984afda6bc94b3
oauth_ref=20d06e0e36920fd24c1885846aeca7ce5bfa9a19
for item in "$u|$ult_ref" "$uc|$uc_ref" "$oauth|$oauth_ref"; do
  repo=${item%|*} rev=${item##*|}
  git -C "$repo" cat-file -e "$rev^{commit}" || exit 2
done
if [[ ! -d "$seed" || -e "$dest" || -L "$dest" ]]; then
  echo 'Provide a staged cache directory and a path for a new output directory.' >&2
  exit 2
fi
specs="$("$JAVA_HOME/bin/java" -XshowSettings:properties -version 2>&1)"
if ! grep -Eq '^[[:space:]]*java\.specification\.version = 17$' <<<"$specs"; then
  echo 'JAVA_HOME must point to JDK 17.' >&2
  exit 2
fi
python3 - "$dest" "$u" "$uc" "$oauth" "$seed" <<'PY_PATHS'
from pathlib import Path
import sys

output, *inputs = (Path(p).resolve() for p in sys.argv[1:])
if any(output == source or source in output.parents for source in inputs):
    raise SystemExit("Output must be outside all input repositories and the staging cache.")
PY_PATHS
mkdir -- "$dest"
dest="$(cd -- "$dest" && pwd -P)"
mkdir "$dest"/{ultimate,uc,oauth2}
git -C "$u" archive "$ult_ref" | tar -xf - -C "$dest/ultimate"
git -C "$uc" archive "$uc_ref" | tar -xf - -C "$dest/uc"
git -C "$oauth" archive "$oauth_ref" | tar -xf - -C "$dest/oauth2"
python3 - "$seed" "$dest" <<'PY'
from pathlib import Path
from shutil import copytree
import sys

seed, out = (Path(p).resolve() for p in sys.argv[1:])
def ignore(path, names):
    return ['geochat'] if Path(path) == seed / 'cj' and 'geochat' in names else []

copytree(seed, out / 'm2', ignore=ignore)
for directory, versions in (
    ('uc', [('1.5.0', '1.5.1', 1), ('2.0.5', '2.0.6', 14)]),
    ('oauth2', [('1.5.0', '1.5.1', 1), ('2.0.5', '2.0.6', 1)]),
):
    poms = {p: p.read_bytes() for p in (out / directory).rglob('pom.xml')}
    for old, new, count in versions:
        old_tag, new_tag = (f'<version>{v}</version>'.encode() for v in (old, new))
        if sum(content.count(old_tag) for content in poms.values()) != count:
            raise SystemExit(f"Unexpected version occurrences in {directory}: {old}")
        poms = {p: content.replace(old_tag, new_tag) for p, content in poms.items()}
    for pom, content in poms.items():
        if pom.read_bytes() != content:
            pom.write_bytes(content)
PY
cat > "$dest/settings.xml" <<'XML'
<settings>
  <mirrors>
    <mirror>
      <id>central-only</id><mirrorOf>*</mirrorOf>
      <url>https://repo.maven.apache.org/maven2</url>
    </mirror>
  </mirrors>
</settings>
XML
# Explicit empty global settings prevents Maven installation-specific defaults.
printf '<settings/>\n' > "$dest/global-settings.xml"
for project in ultimate uc oauth2; do
  printf 'Building %s (offline); see %s/%s.log\n' "$project" "$dest" "$project"
  "$maven" -B -o -gs "$dest/global-settings.xml" -s "$dest/settings.xml" \
    -Dmaven.repo.local="$dest/m2" -Ddockerfile.skip=true -DskipDocker=true \
    -DskipDockerBuild=true -DskipDockerPush=true -DskipDockerTag=true \
    -f "$dest/$project/pom.xml" clean install > "$dest/$project.log" 2>&1
done
python3 - "$dest" <<'PY' | tee "$dest/boot-libs.log"
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import sys

root = Path(sys.argv[1])
built = {}
for path in (root / 'm2/cj/geochat').rglob('*.jar'):
    if path.name in built or path.parent.name in {'1.5.0', '2.0.5'}:
        raise SystemExit(f"Duplicate or stale Maven artifact: {path}")
    built[path.name] = sha256(path.read_bytes()).digest()
total = 0
for project, expected in (('uc', 2), ('oauth2', 5)):
    found = 0
    for path in sorted((root / project).rglob('target/*.jar')):
        with ZipFile(path) as archive:
            libs = [n for n in archive.namelist()
                    if n.startswith('BOOT-INF/lib/cj-geochat-') and n.endswith('.jar')]
            if not libs:
                continue
            for name in libs:
                if built.get(Path(name).name) != sha256(archive.read(name)).digest():
                    raise SystemExit(f"Nonlocal or stale embedded JAR: {path.name}: {name}")
            found += 1
            total += len(libs)
            print(f"{path.name}: {len(libs)} exact locally built project libraries")
    if found != expected:
        raise SystemExit(f"{project}: expected {expected} executable archives, found {found}")
if total != 60:
    raise SystemExit(f"Expected 60 embedded project JARs, found {total}")
print(f"Verified {total} embedded project JARs across 7 executable archives.")
PY
printf '%s\n' "$ult_ref" "$uc_ref" "$oauth_ref" > "$dest/source-revisions.txt"
