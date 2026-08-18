import numpy as np
from galois import GF2
from randextract import ToeplitzHashing

n = 1_000_000              # sifted key length (bits)

leak_ec = 115_000          # LDPC/Cascade syndrome 등 EC 과정에서 공개된 정보량 (bits)
leak_hash = 128          # hash-based verification에서 공개된 정보량 (bits)
leak = leak_ec + leak_hash # 전체 정보누출량 (bits)

s = 64                     # PA security parameter ( = 2 log2(1/ε_PA) )

m = n - leak - s           # final key length (bits)

def load_bitpacked_file(path, n_bits):
    data = np.fromfile(path, dtype=np.uint8)
    bits = np.unpackbits(data, bitorder="big")
    return GF2(bits[:n_bits])

x = load_bitpacked_file("Siftkey.bin", n)

ext = ToeplitzHashing(input_length=n, output_length=m)
seed = GF2.Random(ext.seed_length)

final_key = ext.extract(x, seed)

packed = np.packbits(np.array(final_key, dtype=np.uint8), bitorder="big")
packed.tofile("finalkey.bin")
