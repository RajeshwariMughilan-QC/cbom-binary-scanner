#!/bin/bash
# CryptoAnalysis (CogniCrypt SAST, CrySL) 5.0.1 + its JCA ruleset, and CryptoGuard 04.05.03, into /root/benchtools/jars
set -u
J=/root/benchtools/jars; mkdir -p $J; cd $J
[ -f HeadlessJavaScanner.jar ] || curl -sfL -o HeadlessJavaScanner.jar https://github.com/CROSSINGTUD/CryptoAnalysis/releases/download/5.0.1/HeadlessJavaScanner-5.0.1-jar-with-dependencies.jar || echo "FAILED CryptoAnalysis"
[ -f JavaCryptographicArchitecture.zip ] || curl -sfL -o JavaCryptographicArchitecture.zip https://github.com/CROSSINGTUD/CryptoAnalysis/releases/download/5.0.1/JavaCryptographicArchitecture.zip || echo "FAILED rules"
[ -d rules ] || (mkdir rules && cd rules && unzip -q ../JavaCryptographicArchitecture.zip)
[ -f cryptoguard.jar ] || curl -sfL -o cryptoguard.jar "https://github.com/CryptoGuardOSS/cryptoguard/releases/download/Release_04.05.03_2020-11-25-02-42_/cryptoguard.jar" || echo "FAILED cryptoguard"
ls -la $J; java -jar HeadlessJavaScanner.jar --help 2>&1 | head -40
echo JAVA_TOOLS_DONE
