# waits for the running batch (go, rust) then reruns adversarial, python (nuitka), proguard
while pgrep -f gen_batch.sh >/dev/null; do sleep 15; done
cd /mnt/e/QClairVoyance/binary_analyzer/crypto-bench
echo "=== adversarial2 $(date +%T)"; python3 generators/adversarial/gen_adversarial.py 2>&1 | tail -8
echo "=== python2 $(date +%T)"; python3 generators/python/gen_python.py 2>&1 | tail -4
echo "=== proguard $(date +%T)"; BJVM_ONLY=proguard python3 generators/jvm/gen_jvm.py 2>&1 | tail -4
echo "=== batch2 done $(date +%T)"
