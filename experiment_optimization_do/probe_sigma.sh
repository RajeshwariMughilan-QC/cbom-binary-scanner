#!/usr/bin/env bash
# Where does the ChaCha20 sigma constant ("expand 32-byte k") end up in each build?
# Prints: immediates in code (mov $0x61707865), and the file offset + section of a contiguous 16-byte copy.
cd "$(dirname "$0")/bin"
for v in *; do
  imm=$(objdump -d --no-show-raw-insn "$v" | grep -cE '\$0x61707865')
  off=$(grep -obUaP 'expand 32-byte k' "$v" | head -1 | cut -d: -f1)
  sec=""
  if [ -n "$off" ]; then
    sec=$(readelf -SW "$v" | awk -v o="$off" '/^ *\[ *[0-9]+\]/{sub(/^ *\[ *[0-9]+\] */,""); n=$1; fo=strtonum("0x"$4); sz=strtonum("0x"$5); if (o>=fo && o<fo+sz) print n}')
  fi
  printf '%-28s imm_0x61707865=%-3s table_offset=%-9s section=%s\n' "$v" "$imm" "${off:--}" "${sec:--}"
done
