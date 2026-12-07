# Firecracker GICv2 snapshot fix

Stock Firecracker v1.18.0 skips banked per-vCPU interrupt state on GICv2. After snapshot restore the guest may answer on the network while its timer stalls and SSH hangs. The [local patch](../patches/firecracker-v1.18.0-gicv2-ppi.patch) saves and restores those registers. It targets Firecracker v1.18.0.

## Applying the patch

Run from the VMNook checkout on an ARM64 machine with Docker. Use a fresh source directory.

```bash
patch_file="$PWD/patches/firecracker-v1.18.0-gicv2-ppi.patch"
source_dir="$HOME/firecracker-gicv2-source"
git clone --depth 1 --branch v1.18.0 https://github.com/firecracker-microvm/firecracker.git "$source_dir"
git -C "$source_dir" apply --check "$patch_file"
git -C "$source_dir" apply "$patch_file"
```

Build the release binary in the official container:

```bash
docker run --rm --platform linux/arm64 \
  --mount "type=bind,source=$source_dir,target=/work" \
  --workdir /work \
  public.ecr.aws/firecracker/fcuvm@sha256:36d81dd62f79c2f3ae5f97429d4c1504999539daa27c4797c993efc799702720 \
  cargo build --locked --release --target aarch64-unknown-linux-musl --target-dir /work/target \
  --bin firecracker --jobs 4
```

The binary is `target/aarch64-unknown-linux-musl/release/firecracker`. Copy it to the VM host and install it while the VMs are stopped.

```bash
sudo install -m 755 firecracker /usr/local/bin/firecracker-gicv2-test
```

Record the binary hash alongside the version because the patch leaves the reported version unchanged. The repository keeps the [reference build checksum](../artifacts/firecracker-gicv2/SHA256SUMS), and build outputs are distributed separately.

Run the [KVM regression](testing.md#kvm-regression) on a GICv2 host. Retire snapshots made with the stock build and take fresh snapshots with the patched binary.
