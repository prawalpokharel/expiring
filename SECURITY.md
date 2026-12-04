# Security

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through the repository's **Security → Report a vulnerability** page (GitHub private vulnerability reporting). Include the version (`expiring --version`), what you found and how to reproduce it.

You should get an acknowledgement within a week. Fixes are released as a new version and noted in `CHANGELOG.md`.

Only the latest release is supported.

## What the tool touches

`expiring` is a read-only tool. It is still worth knowing exactly what it reads, sends and prints, because it usually runs in CI with credentials attached.

**Network**

- TLS checks open a connection to each host you list and read the certificate it presents. The certificate is not verified, by design: the tool reports expiry, it does not decide trust. Nothing is sent beyond the handshake.
- Domain checks send each domain name to an RDAP server. By default that is `https://rdap.org`, a public service run by a third party, which redirects to the registry for the domain's TLD. Use `--rdap-url` to choose a different server. Redirects are followed only to `http` or `https` URLs, and never from `https` to `http`; a plain `http://` server is used only if you configure one.

**AWS** (only with `--acm` or `--iam-keys`)

Credentials come from the standard boto3 chain. The calls made are `acm:ListCertificates`, `acm:DescribeCertificate`, `iam:ListUsers` and `iam:ListAccessKeys`. A policy with exactly those four actions is enough:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "acm:ListCertificates",
        "acm:DescribeCertificate",
        "iam:ListUsers",
        "iam:ListAccessKeys"
      ],
      "Resource": "*"
    }
  ]
}
```

**Kubernetes** (only with `--k8s`)

The tool runs `kubectl get secrets --field-selector=type=kubernetes.io/tls -o json`. That returns whole secrets, so the private key (`tls.key`) of every TLS secret in scope passes through the process's memory. Only `tls.crt` is decoded; keys are not parsed, printed or written to disk. The identity running the job needs `get` and `list` on `secrets` in the namespaces it checks, which is a sensitive permission: grant it per namespace where you can, and use `--k8s-namespace`.

**Local files**

Certificate files you name are read. Private-key blocks in the same file are skipped.

**Output**

Names taken from certificates and command output are untrusted, so control characters in them are escaped before the table is printed.

The table and JSON contain hostnames, certificate common names, file paths, IAM user names and access key IDs (not secret keys), and Kubernetes namespace and secret names. In CI these end up in the job log; restrict who can read it if those names are sensitive.
