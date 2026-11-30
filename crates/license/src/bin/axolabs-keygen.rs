use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use license::{sign_license_payload, LicensePayload, ALL_ENTERPRISE_FEATURES};
use rand_core::OsRng;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "axolabs-keygen",
    about = "Standalone developer keypair & offline Enterprise license signer for AxoLabs AI Security Studio"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a fresh Ed25519 private/public keypair (keep private key offline & untracked).
    GenerateKeypair {
        #[arg(long, default_value = ".keys")]
        out_dir: PathBuf,
    },
    /// Sign an offline AXO1 Enterprise license token using a private key file.
    Sign {
        #[arg(long)]
        privkey: PathBuf,
        #[arg(long)]
        org: String,
        #[arg(long, default_value = "enterprise")]
        tier: String,
        #[arg(long, default_value_t = 25)]
        seats: u32,
        #[arg(long, default_value_t = 365)]
        days: i64,
        #[arg(long)]
        features: Option<String>,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::GenerateKeypair { out_dir } => {
            std::fs::create_dir_all(&out_dir)?;
            let signing_key = SigningKey::generate(&mut OsRng);
            let verifying_key = signing_key.verifying_key();

            let priv_path = out_dir.join("ed25519_private.key");
            let pub_path = out_dir.join("ed25519_public.b64");
            let priv_b64 = B64_STD.encode(signing_key.to_bytes());
            let pub_b64 = B64_STD.encode(verifying_key.to_bytes());

            std::fs::write(&priv_path, &priv_b64)?;
            std::fs::write(&pub_path, &pub_b64)?;

            println!("Generated Ed25519 keypair:");
            println!("  Private key (DO NOT COMMIT): {}", priv_path.display());
            println!("  Public key file:             {}", pub_path.display());
            println!("  AXOLABS_LICENSE_PUBKEY={pub_b64}");
        }
        Commands::Sign {
            privkey,
            org,
            tier,
            seats,
            days,
            features,
        } => {
            let raw_priv = std::fs::read_to_string(&privkey)?;
            let bytes = B64_STD.decode(raw_priv.trim())?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "Private key file must contain 32-byte base64 key")?;
            let signing_key = SigningKey::from_bytes(&arr);

            let now = chrono::Utc::now().timestamp();
            let expires_at = now + (days.max(1) * 86400);
            let feature_list: Vec<String> = match features {
                Some(f) => f
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect(),
                None => ALL_ENTERPRISE_FEATURES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            };

            let payload = LicensePayload {
                license_id: format!("axo-{now}"),
                org_name: org,
                tier,
                seats,
                issued_at: now,
                expires_at,
                features: feature_list,
            };

            let token = sign_license_payload(&signing_key, &payload)?;
            println!("{token}");
        }
    }
    Ok(())
}
