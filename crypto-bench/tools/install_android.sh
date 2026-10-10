#!/bin/bash
# Android build-tools 34 (d8, aapt2, apksigner, zipalign) and platform android.jar 34 from dl.google.com into /root/andsdk
set -u
mkdir -p /root/andsdk && cd /root/andsdk
[ -d build-tools ] || { curl -sfL -o bt.zip https://dl.google.com/android/repository/build-tools_r34-linux.zip && unzip -q bt.zip && mv android-14 build-tools || echo "FAILED build-tools"; }
[ -f android.jar ] || { curl -sfL -o plat.zip https://dl.google.com/android/repository/platform-34-ext7_r03.zip && unzip -q -o plat.zip && cp android-14/android.jar . 2>/dev/null || cp */android.jar . || echo "FAILED platform"; }
[ -f r8.jar ] || curl -sfL -o r8.jar https://maven.google.com/com/android/tools/r8/8.5.35/r8-8.5.35.jar || echo "FAILED r8"
ls -la /root/andsdk /root/andsdk/build-tools | head -30
echo ANDROID_DONE
