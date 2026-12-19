use super::Identity;
use anyhow::Result;
use courierust::courierust_crypto::sha256::sha256;
use cronel::proto::base64::encode_pem;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use std::{fs, path::Path};

pub(super) fn identities(dir: &Path) -> Result<[(Identity, [u8; 32]); 3]> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Test CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate()?;
    let ca = dir.join("ca.pem");
    fs::write(
        &ca,
        encode_pem("CERTIFICATE", params.self_signed(&key)?.der()),
    )?;
    let issuer = Issuer::new(params, key);
    let issue = |name: &str| -> Result<(Identity, [u8; 32])> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![name.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.signed_by(&key, &issuer)?;
        let cert_path = dir.join(format!("{name}.pem"));
        let key_path = dir.join(format!("{name}.key"));
        fs::write(&cert_path, encode_pem("CERTIFICATE", cert.der()))?;
        fs::write(&key_path, encode_pem("PRIVATE KEY", &key.serialize_der()))?;
        Ok((
            Identity {
                cert: cert_path.display().to_string(),
                key: key_path.display().to_string(),
                ca: ca.display().to_string(),
            },
            sha256(cert.der()),
        ))
    };
    Ok([
        issue("broker.test")?,
        issue("publisher.test")?,
        issue("consumer.test")?,
    ])
}
