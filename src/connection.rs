#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Source {
    Local,
    Passbolt,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Connection {
    pub id: String,
    pub source: Source,
    pub name: String,
    pub address: String,
    pub username: String,
    /// Folder path like `Customers/Acme`; empty is the root.
    pub folder: String,
    /// Unix seconds of the last launch from this app.
    pub last_used: Option<u64>,
}

impl Connection {
    /// Key used by the UI and the store maps: `l:<id>` for local, `p:<id>` for Passbolt.
    pub fn key(&self) -> String {
        key(self.source, &self.id)
    }
}

pub fn key(source: Source, id: &str) -> String {
    format!("{}:{id}", if source == Source::Local { "l" } else { "p" })
}
