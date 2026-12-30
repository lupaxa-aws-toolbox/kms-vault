<p align="center">
  <a href="https://github.com/lupaxa-aws-toolbox">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/organisations/aws-toolbox/readme-logo.png" alt="AWS Toolbox" />
  </a>
</p>

<h1 align="center">KMS Vault</h1>

List usable AWS KMS keys and encrypt or decrypt data with KMS from the terminal.

Requires Python 3.11 or newer. Credentials come from the standard boto3 chain.
Without `--region`, a non-empty `AWS_REGION` environment variable is used, then `AWS_DEFAULT_REGION` and the shared config file, matching the AWS CLI.

## Install

```bash
pip install lupaxa-kms-vault
```

## Usage

```text
kms-vault list
kms-vault encrypt INPUT --key KEY [--output FILE] [--force] [--context NAME=VALUE]...
kms-vault decrypt INPUT [--key KEY] [--output FILE] [--force] [--context NAME=VALUE]...
```

`--version` is used as `kms-vault --version`. Every subcommand accepts `--profile NAME` and `--region REGION` after the subcommand. `INPUT` is required. Use `-` to read stdin. There is no implicit stdin.

```bash
kms-vault list --profile development --region eu-west-2
kms-vault encrypt secret.bin --key app --output secret.kms
kms-vault decrypt secret.kms --output secret.bin
```

Without `--output`, encrypt and decrypt write the result to stdout. `--force` is valid only with `--output`.

## Options

| Option                         | Purpose                                                                 |
| ------------------------------ | ----------------------------------------------------------------------- |
| `list`                         | Print usable aliases as `ALIAS`, a tab, then `KEY_ID`                   |
| `encrypt`                      | Encrypt `INPUT` with `--key`                                            |
| `decrypt`                      | Decrypt `INPUT`; `--key` is optional                                    |
| `-k`, `--key KEY`              | KMS key ID, alias, or ARN                                               |
| `-o`, `--output FILE`          | Write the result to `FILE` instead of stdout                            |
| `--force`                      | Overwrite an existing output file                                       |
| `--context NAME=VALUE`         | Encryption context pair; repeat for more pairs                          |
| `--profile NAME`               | Use a named AWS profile                                                 |
| `--region REGION`              | Use a named AWS region                                                  |
| `--version`                    | Print the version and exit                                              |
| `--help`                       | Print help and exit                                                     |

## Keys

A `--key` value is normalised as follows, in order:

1. Starts with `arn:`: must be a KMS `key/` or `alias/` ARN, used unchanged.
2. Starts with `alias/`: used unchanged.
3. A UUID-shaped key ID or `mrk-` followed by 32 hex digits: used unchanged.
4. Anything else: `alias/` is prepended. An alias shaped like a key ID must be given with the `alias/` prefix.

Empty values, invalid alias characters, and `alias/aws/` aliases, including in ARN form, are rejected. Whenever a key is given, `DescribeKey` resolves it.
The key must be a customer-managed symmetric encryption key that is enabled. `list` prints only usable aliases, sorted by alias.
`list` skips keys it cannot describe because access is denied or the key is not found, and writes a warning to stderr.
Decrypt without `--key` lets KMS choose the key from the ciphertext.

## Encryption Context

`--context` splits on the first `=`. The name must be non-empty. Duplicate names are a usage error.
The pairs are sent to KMS as `EncryptionContext` and are not stored in the output, so decrypt needs the same pairs.
With no pairs, `EncryptionContext` is omitted.

> **Note:** Encryption context is logged in plaintext by CloudTrail. Do not put secrets in context names or values.

## Formats and Limits

Plaintext of 0 bytes is rejected. The maximum plaintext is 64 MiB (67108864 bytes), because data is processed in memory.
Encoded decrypt input is limited to 96 MiB.

- **Direct, 1 to 4096 bytes:** KMS `Encrypt`. Output is standard base64 of the ciphertext plus one newline. This is the legacy format. Files from the legacy `kms-vault.sh` decrypt directly.
- **Envelope, above 4096 bytes:** KMS `GenerateDataKey` with AES-256-GCM. Output is `kms-vault:v1:` followed by standard base64 of the payload and one newline.

Decrypt ignores ASCII whitespace in the input and otherwise decodes base64 strictly. Plaintext is emitted exactly, with no added newline.

## Output Files

A file input must be a readable regular file. Symlinks to a regular file are followed. Use `-` to read stdin. Output checks run before any KMS call.
The output parent directory must exist. The output must not be a directory, a symlink, or another non-regular file.
The output must not be the input file, including through hard links, even with `--force`. An existing output requires `--force`.

Data goes to a temporary file in the same directory with mode `0600`, is flushed and synced, and is then moved into place. After writing a file, `Wrote FILE` goes to stderr.

## IAM Permissions

| Command   | Permissions                                                              |
| --------- | ------------------------------------------------------------------------ |
| `list`    | `kms:ListAliases`, `kms:DescribeKey`                                     |
| `encrypt` | `kms:DescribeKey`, `kms:Encrypt`, `kms:GenerateDataKey`                  |
| `decrypt` | `kms:Decrypt`; `kms:DescribeKey` when `--key` is given                   |

## Exit Codes

| Code | Meaning                                                   |
| ---- | --------------------------------------------------------- |
| 0    | Success, `--help`, `--version`                            |
| 1    | Operational failure: AWS, credentials, key, input, output |
| 2    | Usage error                                               |

Errors print as `kms-vault: error: MESSAGE` on stderr. Stdout carries only results.

<a href="https://github.com/the-lupaxa-project">
  <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/components/footer-for-child-orgs.svg" alt="The Lupaxa Project Footer" width="100%" />
</a>
