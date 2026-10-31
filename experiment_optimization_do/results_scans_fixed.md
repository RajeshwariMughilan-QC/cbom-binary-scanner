| variant | compiler | flags | size_bytes | symbols | findings | gt_recall | gt_missed | chacha_constant_hit | DES_reported | 3DES_reported | extra_algorithms | sym_unusedLegacyDES | sym_des.NewCipher | sym_main.chacha20Block | sym_main.quarterRound | sym_main.sigma | sigma_table_bytes | des_sbox_bytes | go_buildinfo | crypto/des_string |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| gc_N_l | gc | -gcflags='all=-N -l' -ldflags='' | 4204889 | 4847 | 29 | 14/15 | AES-CBC | chacha20-poly1305@.noptrdata,.text | False | False | 13 | False | False | True | True | True | 1 | 0 | True | 0 |
| gc_N_l_s_w | gc | -gcflags='all=-N -l' -ldflags='-s -w' | 3231896 | 0 | 28 | 14/15 | AES-CBC | chacha20-poly1305@.noptrdata,.text | False | False | 12 | False | False | False | False | False | 1 | 0 | True | 0 |
| gc_default | gc | -gcflags='' -ldflags='' | 3655800 | 3413 | 28 | 14/15 | AES-CBC | chacha20-poly1305@.noptrdata,.text | False | False | 12 | False | False | True | True | True | 1 | 0 | True | 0 |
| gc_default_s_w | gc | -gcflags='' -ldflags='-s -w' | 2437272 | 0 | 27 | 14/15 | AES-CBC | chacha20-poly1305@.noptrdata,.text | False | False | 11 | False | False | False | False | False | 1 | 0 | True | 0 |
| gccgo_O0 | gccgo | -O0 -static-libgo | 24622240 | 75522 | 36 | 15/15 |  | chacha20@.data,.text | True | True | 20 | True | True | True | True | True | 1 | 1 | False | 177 |
| gccgo_O0_lto | gccgo | -O0 -static-libgo -flto | 24612984 | 75484 | 36 | 15/15 |  | chacha20@.data,.text | True | True | 20 | True | True | True | True | True | 1 | 1 | False | 174 |
| gccgo_O0_lto_s | gccgo | -O0 -static-libgo -flto -s | 11700728 | 0 | 26 | 12/15 | AES-CBC AES-GCM P-256 | chacha20@.data,.text | True | False | 14 | False | False | False | False | False | 1 | 1 | False | 37 |
| gccgo_O2 | gccgo | -O2 -static-libgo | 24612920 | 75513 | 36 | 15/15 |  | chacha20@.rodata,.text | True | True | 20 | False | True | False | True | False | 1 | 1 | False | 177 |
| gccgo_O2_lto | gccgo | -O2 -static-libgo -flto | 24592416 | 75436 | 36 | 15/15 |  | chacha20@.rodata,.text | True | True | 20 | False | True | False | True | False | 1 | 1 | False | 174 |
| gccgo_O2_lto_s | gccgo | -O2 -static-libgo -flto -s | 11684344 | 0 | 26 | 12/15 | AES-CBC AES-GCM P-256 | chacha20@.rodata,.text | True | False | 14 | False | False | False | False | False | 1 | 1 | False | 37 |
| gccgo_O3 | gccgo | -O3 -static-libgo | 24614472 | 75512 | 36 | 15/15 |  | chacha20@.rodata,.text | True | True | 20 | False | True | False | False | False | 1 | 1 | False | 177 |
| gccgo_O3_lto | gccgo | -O3 -static-libgo -flto | 24593984 | 75435 | 36 | 15/15 |  | chacha20@.rodata,.text | True | True | 20 | False | True | False | False | False | 1 | 1 | False | 174 |
| gccgo_O3_lto_s | gccgo | -O3 -static-libgo -flto -s | 11684344 | 0 | 26 | 12/15 | AES-CBC AES-GCM P-256 | chacha20@.rodata,.text | True | False | 14 | False | False | False | False | False | 1 | 1 | False | 37 |
| gccgo_Os | gccgo | -Os -static-libgo | 24612920 | 75513 | 36 | 15/15 |  | chacha20@.text | True | True | 20 | False | True | False | True | False | 0 | 1 | False | 177 |
| gccgo_Os_lto | gccgo | -Os -static-libgo -flto | 24592448 | 75436 | 36 | 15/15 |  | chacha20@.text | True | True | 20 | False | True | False | True | False | 0 | 1 | False | 174 |
| gccgo_Os_lto_s | gccgo | -Os -static-libgo -flto -s | 11684344 | 0 | 26 | 12/15 | AES-CBC AES-GCM P-256 | chacha20@.text | True | False | 14 | False | False | False | False | False | 0 | 1 | False | 37 |
| gccgo_O0_dynlibgo | gccgo | -O0 | 96984 | 196 | 19 | 13/15 | AES-CBC AES-GCM | chacha20@.data | True | False | 6 | True | False | True | True | True | 1 | 0 | False | 7 |
| gccgo_O2_dynlibgo | gccgo | -O2 | 91304 | 187 | 18 | 13/15 | AES-CBC AES-GCM | chacha20@.rodata | False | False | 5 | False | False | False | True | False | 1 | 0 | False | 5 |
| gccgo_Os_lto_gcsections_s | gccgo | -Os -static-libgo -flto -ffunction-sections -fdata-sections -Wl,--gc-sections -s | 11397624 | 0 | 26 | 12/15 | AES-CBC AES-GCM P-256 | chacha20@.text | True | False | 14 | False | False | False | False | False | 0 | 1 | False | 37 |
| gccgo9_O0 | gccgo | -O0 -static-libgo | 20159992 | 62217 | 31 | 14/14 |  | chacha20@.data,.text | True | True | 14 | True | True | True | True | True | 1 | 1 | False | 35 |
| gccgo9_O2 | gccgo | -O2 -static-libgo | 20147072 | 62178 | 31 | 14/14 |  | chacha20@.text | True | True | 14 | False | True | False | True | False | 0 | 1 | False | 35 |
| gccgo9_O2_s | gccgo | -O2 -static-libgo -s | 9021872 | 0 | 20 | 11/14 | AES-CBC AES-GCM P-256 | salsa20-family@.text | True | False | 7 | False | False | False | False | False | 0 | 1 | False | 12 |
| gccgo9_O2_dynlibgo | gccgo | -O2 | 84152 | 135 | 16 | 12/14 | AES-CBC AES-GCM | salsa20-family@.text | True | False | 4 | False | False | False | True | False | 0 | 0 | False | 2 |
| gccgo10_O0 | gccgo | -O0 -static-libgo | 22332272 | 64518 | 33 | 15/15 |  | chacha20@.data,.text | True | True | 15 | True | True | True | True | True | 1 | 1 | False | 40 |
| gccgo10_O2 | gccgo | -O2 -static-libgo | 22324832 | 64473 | 33 | 15/15 |  | chacha20@.text | True | True | 15 | False | True | False | True | False | 0 | 1 | False | 40 |
| gccgo10_O2_s | gccgo | -O2 -static-libgo -s | 10206656 | 0 | 22 | 12/15 | AES-CBC AES-GCM P-256 | salsa20-family@.text | True | False | 8 | False | False | False | False | False | 0 | 1 | False | 20 |
| gccgo10_O2_dynlibgo | gccgo | -O2 | 98384 | 137 | 16 | 13/15 | AES-CBC AES-GCM | salsa20-family@.text | False | False | 3 | False | False | False | True | False | 0 | 0 | False | 2 |
| gccgo12_O0 | gccgo | -O0 -static-libgo | 24317408 | 75477 | 36 | 15/15 |  | chacha20@.data,.text | True | True | 20 | True | True | True | True | True | 1 | 1 | False | 177 |
| gccgo12_O2 | gccgo | -O2 -static-libgo | 24312264 | 75468 | 36 | 15/15 |  | chacha20@.rodata,.text | True | True | 20 | False | True | False | True | False | 1 | 1 | False | 177 |
| gccgo12_O2_s | gccgo | -O2 -static-libgo -s | 11672160 | 0 | 26 | 12/15 | AES-CBC AES-GCM P-256 | chacha20@.rodata,.text | True | False | 14 | False | False | False | False | False | 1 | 1 | False | 40 |
| gccgo12_O2_dynlibgo | gccgo | -O2 | 90544 | 187 | 18 | 13/15 | AES-CBC AES-GCM | chacha20@.rodata | False | False | 5 | False | False | False | True | False | 1 | 0 | False | 5 |
| gccgo14_O0 | gccgo | -O0 -static-libgo | 25096056 | 75520 | 36 | 15/15 |  | chacha20@.data,.text | True | True | 20 | True | True | True | True | True | 1 | 1 | False | 177 |
| gccgo14_O2 | gccgo | -O2 -static-libgo | 25092376 | 75510 | 36 | 15/15 |  | chacha20@.rodata,.text | True | True | 20 | False | True | False | False | False | 1 | 1 | False | 177 |
| gccgo14_O2_s | gccgo | -O2 -static-libgo -s | 11718224 | 0 | 26 | 12/15 | AES-CBC AES-GCM P-256 | chacha20@.rodata,.text | True | False | 14 | False | False | False | False | False | 1 | 1 | False | 40 |
| gccgo14_O2_dynlibgo | gccgo | -O2 | 92856 | 186 | 18 | 13/15 | AES-CBC AES-GCM | chacha20@.rodata,.text | False | False | 5 | False | False | False | False | False | 1 | 0 | False | 5 |
