use crate::{handle_client_error, BrandingOpt, DomainOpt, KanidmClientParser, OpType};
use anyhow::{Context, Error};
use kanidm_proto::internal::{BrandingPut, BrandingTheme, ImageValue, BRANDING_MAX_REQUEST_BYTES};
use std::{
    fs::{read, read_to_string, File},
    io::Read,
    path::Path,
};

impl DomainOpt {
    pub async fn exec(&self, opt: KanidmClientParser) {
        match self {
            DomainOpt::Branding(branding) => branding.exec(opt).await,
            DomainOpt::ApplySchemaManifest { path } => {
                let manifest = match read_to_string(path) {
                    Ok(manifest) => manifest,
                    Err(err) => {
                        eprintln!("Failed to read schema manifest '{}': {err}", path.display());
                        std::process::exit(1);
                    }
                };
                let client = opt.to_client(OpType::Write).await;
                match client.idm_domain_apply_schema_manifest(&manifest).await {
                    Ok(()) => println!("Success"),
                    Err(err) => handle_client_error(err, opt.output_mode),
                }
            }
            DomainOpt::ShowSchemaManifest => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_domain_get_schema_manifest().await {
                    Ok(Some(manifest)) => println!("{manifest}"),
                    Ok(None) => println!("null"),
                    Err(err) => handle_client_error(err, opt.output_mode),
                }
            }
            DomainOpt::SetDisplayname(dopt) => {
                eprintln!(
                    "Attempting to set the domain's display name to: {:?}",
                    dopt.new_display_name
                );
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_domain_set_display_name(&dopt.new_display_name)
                    .await
                {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetLdapMaxQueryableAttrs {
                new_max_queryable_attrs,
            } => {
                eprintln!(
                    "Attempting to set the maximum number of queryable LDAP attributes to: {new_max_queryable_attrs:?}"
                );
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_domain_set_ldap_max_queryable_attrs(*new_max_queryable_attrs)
                    .await
                {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetLdapBasedn { new_basedn } => {
                eprintln!("Attempting to set the domain's ldap basedn to: {new_basedn:?}");
                let client = opt.to_client(OpType::Write).await;
                match client.idm_domain_set_ldap_basedn(new_basedn).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetLdapAllowUnixPasswordBind { enable } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_set_ldap_allow_unix_password_bind(*enable).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetAllowAccountRecovery { enable } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_set_domain_allow_account_recovery(*enable).await {
                    Ok(_) => {
                        if *enable {
                            println!("Success ✉️")
                        } else {
                            println!("Success")
                        }
                    }
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetAllowEmailLogin { enable } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_set_domain_allow_email_login(*enable).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetAllowEasterEggs { enable } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_set_domain_allow_easter_eggs(*enable).await {
                    Ok(_) => {
                        if *enable {
                            println!("Success 🎉 🥚 🎉")
                        } else {
                            println!("Success")
                        }
                    }
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::Show => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_domain_get().await {
                    Ok(e) => println!("{e}"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::RevokeKey { key_id } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_domain_revoke_key(key_id).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetImage { path, image_type } => {
                let client = opt.to_client(OpType::Write).await;
                let img_res: Result<ImageValue, Error> = (move || {
                    let file_name = path
                        .file_name()
                        .context("Please pass a file")?
                        .to_str()
                        .context("Path contains non utf-8")?
                        .to_string();

                    let image_type = match image_type {
                        Some(val) => val.clone(),
                        None => {
                        path
                            .extension().context("Path has no extension so we can't infer the imageType, or you could pass the optional imageType argument yourself.")?
                            .to_str().context("Path contains invalid utf-8")?
                            .try_into()
                            .map_err(Error::msg)?
                        }
                    };

                    let read_res = read(path);
                    match read_res {
                        Ok(data) => Ok(ImageValue::new(file_name, image_type, data)),
                        Err(err) => {
                            if opt.debug {
                                eprintln!(
                                    "{}",
                                    kanidm_lib_file_permissions::diagnose_path(path.as_ref())
                                );
                            }
                            Err(err).context(format!("Failed to read file at '{}'", path.display()))
                        }
                    }
                })();

                let img = match img_res {
                    Ok(img) => img,
                    Err(err) => {
                        eprintln!("{err}");
                        return;
                    }
                };

                match client.idm_domain_update_image(img).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::RemoveImage => {
                let client = opt.to_client(OpType::Write).await;

                match client.idm_domain_delete_image().await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
        }
    }
}

impl BrandingOpt {
    async fn exec(&self, opt: KanidmClientParser) {
        match self {
            Self::Reset => {
                eprintln!("Reset removes the current theme even if it has changed.");
                let client = opt.to_client(OpType::Write).await;
                match client.idm_domain_branding_reset().await {
                    Ok(()) => println!("Branding reset"),
                    Err(error) => handle_client_error(error, opt.output_mode),
                }
            }
            Self::Export => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_domain_branding_get().await {
                    Ok(info) => {
                        let Some(theme) = info.theme else {
                            eprintln!("No editable theme to export. Branding is {:?}.", info.state);
                            std::process::exit(1);
                        };
                        match serde_json::to_string_pretty(&theme) {
                            Ok(json) => println!("{json}"),
                            Err(_) => {
                                eprintln!("Failed to encode the theme");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(error) => handle_client_error(error, opt.output_mode),
                }
            }
            Self::Import { path } => {
                let theme = match read_branding_theme(path) {
                    Ok(theme) => theme,
                    Err(error) => {
                        eprintln!("{error}");
                        std::process::exit(1);
                    }
                };
                let client = opt.to_client(OpType::Write).await;
                let info = match client.idm_domain_branding_get().await {
                    Ok(info) => info,
                    Err(error) => {
                        handle_client_error(error, opt.output_mode);
                        return;
                    }
                };
                let request = BrandingPut {
                    base_revision: info.revision,
                    theme: Some(theme),
                };
                match client.idm_domain_branding_put(&request).await {
                    Ok(info) => println!("Published on this server ({})", info.revision),
                    Err(error) => handle_client_error(error, opt.output_mode),
                }
            }
        }
    }
}

fn read_branding_theme(path: &Path) -> anyhow::Result<BrandingTheme> {
    let mut contents = Vec::new();
    File::open(path)
        .with_context(|| format!("Failed to open theme file '{}'", path.display()))?
        .take((BRANDING_MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut contents)
        .with_context(|| format!("Failed to read theme file '{}'", path.display()))?;
    anyhow::ensure!(
        contents.len() <= BRANDING_MAX_REQUEST_BYTES,
        "Theme file is too large"
    );
    BrandingTheme::from_json(&contents).map_err(|error| {
        if let Err(syntax) = serde_json::from_slice::<&serde_json::value::RawValue>(&contents) {
            return anyhow::anyhow!(
                "Invalid theme JSON at line {} column {}",
                syntax.line(),
                syntax.column()
            );
        }
        let details = serde_json::to_string(&error).unwrap_or_else(|_| error.to_string());
        anyhow::anyhow!("Invalid theme JSON: {details}")
    })
}

#[cfg(test)]
mod branding_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn branding_import_reuses_the_wire_parser() {
        let tmp = tempfile::tempdir().expect("temporary directory");
        let file = tmp.path().join("theme.json");
        for input in [
            include_bytes!(
                "../../../../../server/testkit/tests/testkit/fixtures/branding-split.json"
            )
            .as_slice(),
            include_bytes!(
                "../../../../../server/testkit/tests/testkit/fixtures/branding-centred.json"
            )
            .as_slice(),
        ] {
            std::fs::write(&file, input).expect("write theme");
            assert_eq!(
                read_branding_theme(&file)
                    .expect("read theme")
                    .fields
                    .images()
                    .count(),
                7
            );
        }
        std::fs::write(&file, br#"{"format":1,"welcome":{"heading":false}}"#)
            .expect("write invalid theme");
        let Err(error) = read_branding_theme(&file) else {
            panic!("expected a field error");
        };
        assert!(error.to_string().contains("welcome.heading"));
        std::fs::write(&file, b"{\n  \"format\": 1,\n  @\n}").expect("write invalid JSON");
        let Err(error) = read_branding_theme(&file) else {
            panic!("expected a JSON syntax error");
        };
        assert_eq!(error.to_string(), "Invalid theme JSON at line 3 column 3");
        File::create(&file)
            .expect("open draft")
            .write_all(&vec![b' '; BRANDING_MAX_REQUEST_BYTES + 1])
            .expect("write draft");
        let Err(error) = read_branding_theme(&file) else {
            panic!("expected the size limit");
        };
        assert_eq!(error.to_string(), "Theme file is too large");
    }
}
