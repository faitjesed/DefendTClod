use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub ip: String,
    pub apps: Vec<PathBuf>,
    #[serde(default)]
    pub adapter: String,
}

#[derive(Serialize, Deserialize)]
pub struct Config {
    pub profiles: Vec<Profile>,
    pub selected: usize,
    pub enabled: bool,
    #[serde(default = "default_notifications")]
    pub notifications: bool,
}

fn default_notifications() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            profiles: vec![Profile {
                name: "My VPN".into(),
                ..Profile::default()
            }],
            selected: 0,
            enabled: false,
            notifications: true,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> (Self, String) {
        let (mut config, message) = match fs::read(path) {
            Ok(data) => match serde_json::from_slice::<Self>(&data) {
                Ok(config) => (config, String::new()),
                Err(error) => (
                    Self::default(),
                    format!("Profile file could not be read: {error}"),
                ),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                (Self::default(), String::new())
            }
            Err(error) => (
                Self::default(),
                format!("Profile file could not be opened: {error}"),
            ),
        };
        if config.profiles.is_empty() || config.selected >= config.profiles.len() {
            config = Self::default();
        }
        (config, message)
    }

    pub fn save(&self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, serde_json::to_vec_pretty(self)?)?;
        fs::rename(temporary, path)?;
        Ok(())
    }

    pub fn disable_after_reset(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        if let Ok(data) = fs::read(path) {
            if let Ok(mut config) = serde_json::from_slice::<Self>(&data) {
                config.enabled = false;
                config.save(path)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_profiles_without_adapter_remain_compatible() {
        let config: Config = serde_json::from_str(r#"{"profiles":[{"name":"Old","ip":"203.0.113.42","apps":["C:\\Apps\\Claude.exe"]}],"selected":0,"enabled":true}"#).unwrap();
        assert_eq!(config.profiles[0].adapter, "");
        assert!(config.enabled);
        assert!(config.notifications);
    }
}
