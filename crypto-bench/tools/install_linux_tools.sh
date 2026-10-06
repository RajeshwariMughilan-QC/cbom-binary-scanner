#!/bin/bash
# Installs third-party detection tools into /root/benchtools (WSL Ubuntu). Records versions in tool_versions.txt.
set -u
T=/root/benchtools; mkdir -p $T; cd $T
LOG=$T/install.log; exec > >(tee -a $LOG) 2>&1
python3 -m venv $T/venv 2>&1 | tail -1
$T/venv/bin/pip install -q --upgrade pip
for p in flare-capa sslyze ssh-audit cve-bin-tool yara-python; do
  echo "== pip $p"; $T/venv/bin/pip install -q $p 2>&1 | tail -2
done
# capa rules (matching capa release)
CAPAV=$($T/venv/bin/pip show flare-capa | awk '/^Version/{print $2}')
echo "capa version $CAPAV"
if [ ! -d $T/capa-rules ]; then
  curl -sL -o capa-rules.zip https://github.com/mandiant/capa-rules/archive/refs/tags/v$CAPAV.zip && unzip -q capa-rules.zip && mv capa-rules-$CAPAV capa-rules || echo "capa-rules download FAILED"
fi
# findcrypt-yara
[ -f findcrypt3.rules ] || curl -sL -o findcrypt3.rules https://raw.githubusercontent.com/polymorf/findcrypt-yara/master/findcrypt3.rules || echo "findcrypt FAILED"
# signsrch (aluigi)
if [ ! -x $T/signsrch/signsrch ]; then
  mkdir -p signsrch && cd signsrch
  curl -sL -o signsrch.zip https://aluigi.altervista.org/mytoolz/signsrch.zip || curl -sL -o signsrch.zip http://aluigi.org/mytoolz/signsrch.zip
  unzip -qo signsrch.zip; ls; cd ..
fi
# syft
if [ ! -x $T/bin/syft ]; then
  mkdir -p bin; curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b $T/bin || echo "syft FAILED"
fi
# testssl.sh
[ -d testssl.sh ] || git clone -q --depth 1 https://github.com/testssl/testssl.sh.git || echo "testssl FAILED"
echo INSTALL_DONE
