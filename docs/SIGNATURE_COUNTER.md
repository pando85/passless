# Signature counter

Every sign-in carries a signature counter. A site may refuse a counter that is not higher than the last one
it saw, as a sign that the passkey was cloned
([WebAuthn, section 6.1.1](https://www.w3.org/TR/webauthn-3/#sctn-sign-counter)). Many sites ignore it.

```toml
[security]
signature_counter = "clock" # or "increment", "constant"
```

Also `--signature-counter` and `PASSLESS_SIGNATURE_COUNTER`.

| Value | Counter of a sign-in |
|-------|----------------------|
| `clock` (default) | The unix time in seconds, or the stored counter plus one if that is higher |
| `increment` | The stored counter plus one |
| `constant` | Always 0 |

`constant_signature_counter = true` means `constant` and wins over `signature_counter`.

## What the clock changes

Several copies of one passkey can sign in, for example on two computers, or on your computer and at a
remote agent, although they do not know of each other's sign-ins. A restored backup works as well. For a
passkey that exists only once, nothing changes for the site: its counter still goes up at every sign-in.

- **Sites can no longer detect a cloned passkey by the counter**, as every copy signs in with a counter that
  looks right. If your passkeys exist only once and you want to keep that signal, set `increment`.
- **Every copy must use `clock`.** A copy with an older passless or with `increment` falls behind, and strict
  sites refuse it.
- **Every machine needs the right time** (NTP). A copy whose clock is behind is refused at strict sites
  until its clock is right. After a sign-in with a clock that was ahead, the other copies are refused until
  their clocks reach that time.
- **Two copies in the same second:** the site can refuse the second one. The same can happen if a copy signs
  in while a prompt is open on another one. Try again.
- A counter never goes down and never wraps. It has 32 bits, enough until the year 2106.

## Changing the value later

- **To `constant`: strict sites refuse the passkey** once they have seen a higher counter, and they have after
  its first sign-in with `clock` or `increment`. Choose `constant` before the first sign-in.
- From `clock` to `increment`: works with one copy, as the stored counter goes on. With several copies it does not.
- To `clock`: works at any time. Change all copies.
