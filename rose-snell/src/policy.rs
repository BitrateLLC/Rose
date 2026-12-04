use crate::{Error, Result};
use std::collections::HashMap;
use std::sync::RwLock;

/// A multi-user entry associating a client key with an optional display name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnellUser {
    pub name: Option<String>,
    pub key: Vec<u8>,
}

impl SnellUser {
    pub fn new(key: impl AsRef<[u8]>) -> Self {
        Self {
            name: None,
            key: key.as_ref().to_vec(),
        }
    }

    pub fn named(name: impl Into<String>, key: impl AsRef<[u8]>) -> Self {
        Self {
            name: Some(name.into()),
            key: key.as_ref().to_vec(),
        }
    }
}

pub(crate) struct UserStore {
    /// Fixed at construction time: multi-user mode never silently downgrades to
    /// unauthenticated single-user PSK mode when updated to an empty user list.
    multi_user: bool,
    inner: RwLock<HashMap<Vec<u8>, Option<String>>>,
}

impl UserStore {
    pub(crate) fn new(
        users: &[SnellUser],
        legacy_keys: &[Vec<u8>],
        explicit_multi_user: bool,
    ) -> Result<Self> {
        let map = build_user_map(users, legacy_keys)?;
        let multi_user = explicit_multi_user || !map.is_empty();
        Ok(Self {
            multi_user,
            inner: RwLock::new(map),
        })
    }

    pub(crate) fn update(&self, users: &[SnellUser]) -> Result<()> {
        if !self.multi_user {
            return Err(Error::AuthenticationFailed);
        }
        let map = build_user_map(users, &[])?;
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = map;
        Ok(())
    }

    /// Authenticates `client_id`.
    ///
    /// In single-user mode (`multi_user == false`), always succeeds with `Ok(None)`.
    /// In multi-user mode (`multi_user == true`), returns `Ok(user_name)` when matched
    /// or `Err(Error::AuthenticationFailed)` otherwise — including when the user table
    /// is currently empty (fail-closed).
    pub(crate) fn authenticate(&self, client_id: &[u8]) -> Result<Option<String>> {
        if !self.multi_user {
            return Ok(None);
        }
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .get(client_id)
            .cloned()
            .ok_or(Error::AuthenticationFailed)
    }
}

fn build_user_map(
    users: &[SnellUser],
    legacy_keys: &[Vec<u8>],
) -> Result<HashMap<Vec<u8>, Option<String>>> {
    let mut map = HashMap::with_capacity(users.len() + legacy_keys.len());
    for user in users {
        validate_user_key(&user.key)?;
        if map.insert(user.key.clone(), user.name.clone()).is_some() {
            return Err(Error::AuthenticationFailed);
        }
    }
    for key in legacy_keys {
        validate_user_key(key)?;
        if map.insert(key.clone(), None).is_some() {
            return Err(Error::AuthenticationFailed);
        }
    }
    Ok(map)
}

fn validate_user_key(key: &[u8]) -> Result<()> {
    if key.len() > u8::MAX as usize {
        return Err(Error::UserKeyTooLong);
    }
    if key.is_empty() {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}
