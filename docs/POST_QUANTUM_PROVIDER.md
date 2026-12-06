# Post-quantum provider setup

NQL calls standardized ML-KEM-768 and ML-DSA-65 through the Open Quantum Safe
liboqs-python binding. NQL does not implement these algorithms itself.

## Required provider baseline

Use a maintained and patched liboqs/liboqs-python build. **liboqs-python
0.16.0.2 or newer is required** because earlier versions had a public-key
length-validation vulnerability affecting ML-KEM encapsulation and ML-DSA
verification. Keep the native liboqs library and Python binding on compatible
releases, and track upstream security advisories.

The binding depends on the native liboqs library. Follow the upstream
installation/build instructions for your operating system; simply installing
the NQL Python package does not install or validate the native provider.

## API smoke check

After installing a patched provider, verify that both exact algorithm names
are enabled:

```python
import oqs

assert "ML-KEM-768" in oqs.get_enabled_kem_mechanisms()
assert "ML-DSA-65" in oqs.get_enabled_sig_mechanisms()
```

Then run the NQL test suite. If the provider is absent or either algorithm is
disabled, NQL raises an error and does not fall back to a weaker algorithm.

## Key handling warning

The current adapter returns secret keys as Python bytes for integration
testing. Python bytes cannot be reliably zeroized. Do not use this key-handling
model for production. A later vault milestone must move long-lived secrets
into an appropriate OS keystore or hardware-backed boundary, with explicit
lifecycle and recovery design.
