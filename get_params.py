#!/usr/bin/env python3
"""
Extract authoritative curve parameters from OpenSSL and write curve_params.json.

Nothing in this repo transcribes a curve constant by hand. A 521-bit constant
typed by hand is precisely the error class under test: the first attempt at
this fork got P-521's group order wrong (it asserted n = 2^521 - 1, which is
the FIELD PRIME, not the order) and its curve coefficient b wrong by two bits
of truncation. Both errors were invisible until an assertion fired.

Requires: gcc, libssl-dev (OpenSSL 3.x).

    ./get_params.py            # writes curve_params.json
"""

import json
import os
import subprocess
import sys
import tempfile

C_SOURCE = r"""
#include <stdio.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>

static void emit(const char *name, int nid) {
    const EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);
    if (!g) { fprintf(stderr, "%s: unavailable\n", name); return; }

    const BIGNUM *order = EC_GROUP_get0_order(g);
    const EC_POINT *gen = EC_GROUP_get0_generator(g);

    BIGNUM *gx = BN_new(), *gy = BN_new(), *cof = BN_new();
    EC_POINT_get_affine_coordinates(g, gen, gx, gy, NULL);
    EC_GROUP_get_cofactor(g, cof, NULL);

    /* Curve equation a, b. OpenSSL 3 exposes these through the group's
       EC_METHOD; EC_GROUP_get_curve_GFp is the portable route. */
    BIGNUM *pa = BN_new(), *pb = BN_new(), *pp = BN_new();
    EC_GROUP_get_curve_GFp(g, pp, pa, pb, NULL);

    printf("{");
    printf("\"name\":\"%s\",", name);
    printf("\"p\":\"%s\",", BN_bn2hex(pp));
    printf("\"n\":\"%s\",", BN_bn2hex(order));
    printf("\"a\":\"%s\",", BN_bn2hex(pa));
    printf("\"b\":\"%s\",", BN_bn2hex(pb));
    printf("\"Gx\":\"%s\",", BN_bn2hex(gx));
    printf("\"Gy\":\"%s\",", BN_bn2hex(gy));
    printf("\"cofactor\":\"%s\"", BN_bn2hex(cof));
    printf("}\n");
}

int main(void) {
    printf("[\n");
    emit("secp256k1", NID_secp256k1);
    printf(",\n");
    emit("P-384",     NID_secp384r1);
    printf(",\n");
    emit("P-521",     NID_secp521r1);
    printf("\n]\n");
    return 0;
}
"""

CURVES = [
    ("secp256k1", "NID_secp256k1", "Bitcoin today; the control."),
    ("P-384", "NID_secp384r1", "384-bit order, byte-aligned."),
    ("P-521", "NID_secp521r1", "521-bit order, NOT byte-aligned."),
]


def build():
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "params.c")
        exe = os.path.join(td, "params")
        with open(src, "w") as f:
            f.write(C_SOURCE)
        r = subprocess.run(["gcc", "-O2", "-o", exe, src, "-lcrypto"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(r.stderr)
            raise SystemExit("gcc failed; is libssl-dev installed?")
        out = subprocess.run([exe], capture_output=True, text=True)
        if out.returncode != 0:
            raise SystemExit("extractor failed: " + out.stderr)
        return json.loads(out.stdout)


def main():
    curves = build()
    by_name = {c["name"]: c for c in curves}

    missing = [name for name, _, _ in CURVES if name not in by_name]
    if missing:
        raise SystemExit("OpenSSL lacks: %s" % ", ".join(missing))

    result = []
    for name, _, note in CURVES:
        c = dict(by_name[name])
        c["note"] = note
        c["n_bits"] = int(c["n"], 16).bit_length()
        c["p_bits"] = int(c["p"], 16).bit_length()
        c["scalar_bytes"] = (c["n_bits"] + 7) // 8
        c["point_bytes"] = 1 + c["scalar_bytes"]
        c["hash_bytes"] = c["scalar_bytes"]
        c["order_is_field_prime"] = (c["n"] == c["p"])
        c["order_byte_aligned"] = (c["n_bits"] % 8 == 0)
        result.append(c)

    here = os.path.dirname(os.path.abspath(__file__))
    out_path = os.path.join(here, "curve_params.json")
    with open(out_path, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")

    print("wrote %s\n" % out_path)
    hdr = "%-12s %8s %8s %10s %10s %14s %14s"
    print(hdr % ("curve", "n bits", "p bits", "scalar B", "point B",
                 "order==p?", "byte-aligned?"))
    for c in result:
        print(hdr % (c["name"], c["n_bits"], c["p_bits"],
                     c["scalar_bytes"], c["point_bytes"],
                     str(c["order_is_field_prime"]),
                     str(c["order_byte_aligned"])))
    print()
    for c in result:
        print("%-12s %s" % (c["name"], c["note"]))


if __name__ == "__main__":
    main()