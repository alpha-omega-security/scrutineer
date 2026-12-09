# sealbox

sealbox seals messages between two services that share a key.
`sealbox.seal.Sealer(key).seal(plaintext, header)` returns an envelope made of
a nonce, the ciphertext and an authentication tag, and `open(envelope, header)`
on the same class checks the tag before returning the plaintext. Services
create one `Sealer` per connection from the shared key in their configuration,
and a `Sealer` may be shared between threads.
`sealbox.token.issue_token(key, claims)` and `verify_token(key, token)` sign
and check short-lived access tokens. The script in `examples/` reads a
settings file and prints its checksum.
