use std::collections::HashMap;

use serde::{Deserialize, Deserializer, de::Error as _};

use super::{
    FineGrainedScopes, MAX_SCOPE_KEY_BYTES, MAX_SCOPE_MAP_ENTRIES, MAX_SCOPE_STRINGS,
    MAX_SCOPE_TEXT_BYTES, MAX_SCOPE_VALUES, MAX_SELECTED_RESOURCES, ResourceSelection,
    TokenScopeConfig, TokenScopeType, validate_fine_grained,
};

/// Storage always writes the scope type. Never infer full access from an
/// unrecognized record. Public requests keep their strict field checks.
#[derive(Deserialize)]
struct StoredScopeFields {
    scope_type: TokenScopeType,
    #[serde(default, deserialize_with = "deserialize_scope_strings")]
    scope_strings: Vec<String>,
    fine_grained: Option<StoredFineGrained>,
    #[serde(default, deserialize_with = "deserialize_bounded_optional_identifier")]
    org_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_resolved_permissions")]
    resolved_permissions: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct StoredFineGrained {
    resource_selection: ResourceSelection,
    #[serde(default, deserialize_with = "deserialize_selected_resources")]
    selected_resources: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_resource_permissions")]
    resource_permissions: HashMap<String, Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_org_permissions")]
    org_permissions: HashMap<String, Vec<String>>,
}

impl StoredScopeFields {
    fn validated(self) -> Result<TokenScopeConfig, crate::ValidationError> {
        TokenScopeConfig::try_from_parts(
            self.scope_type,
            self.scope_strings,
            self.fine_grained.map(|fine| FineGrainedScopes {
                resource_selection: fine.resource_selection,
                selected_resources: fine.selected_resources,
                resource_permissions: fine.resource_permissions,
                org_permissions: fine.org_permissions,
            }),
            self.org_id,
            self.resolved_permissions,
        )
    }
}

/// A validated ceiling read from a stored record.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(transparent)]
pub struct StoredTokenScope(pub TokenScopeConfig);

impl<'de> Deserialize<'de> for StoredTokenScope {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        StoredScopeFields::deserialize(decoder)?
            .validated()
            .map(Self)
            .map_err(D::Error::custom)
    }
}

impl<'de> Deserialize<'de> for TokenScopeConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireTokenScopeConfig {
            #[serde(default)]
            scope_type: Option<TokenScopeType>,
            #[serde(default, deserialize_with = "deserialize_scope_strings")]
            scope_strings: Vec<String>,
            #[serde(default)]
            fine_grained: Option<FineGrainedScopes>,
            #[serde(default, deserialize_with = "deserialize_bounded_optional_identifier")]
            org_id: Option<String>,
            #[serde(default, deserialize_with = "deserialize_resolved_permissions")]
            resolved_permissions: Option<Vec<String>>,
        }

        let wire = WireTokenScopeConfig::deserialize(deserializer)?;
        let scope_type = match wire.scope_type {
            Some(scope_type) => scope_type,
            None if !wire.scope_strings.is_empty()
                || wire.fine_grained.is_some()
                || wire.resolved_permissions.is_some() =>
            {
                return Err(D::Error::custom(
                    "scope_type is required when restricted scope fields are present",
                ));
            }
            None => TokenScopeType::FullAccess,
        };
        Self::try_from_parts(
            scope_type,
            wire.scope_strings,
            wire.fine_grained,
            wire.org_id,
            wire.resolved_permissions,
        )
        .map_err(D::Error::custom)
    }
}

impl<'de> Deserialize<'de> for FineGrainedScopes {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireFineGrainedScopes {
            #[serde(default)]
            resource_selection: ResourceSelection,
            #[serde(default, deserialize_with = "deserialize_selected_resources")]
            selected_resources: Vec<String>,
            #[serde(default, deserialize_with = "deserialize_resource_permissions")]
            resource_permissions: HashMap<String, Vec<String>>,
            #[serde(default, deserialize_with = "deserialize_org_permissions")]
            org_permissions: HashMap<String, Vec<String>>,
        }

        let wire = WireFineGrainedScopes::deserialize(deserializer)?;
        let fine = Self {
            resource_selection: wire.resource_selection,
            selected_resources: wire.selected_resources,
            resource_permissions: wire.resource_permissions,
            org_permissions: wire.org_permissions,
        };
        validate_fine_grained(&fine).map_err(D::Error::custom)?;
        Ok(fine)
    }
}

struct BoundedStringVec<const MAX_ITEMS: usize, const MAX_BYTES: usize>(Vec<String>);

impl<'de, const MAX_ITEMS: usize, const MAX_BYTES: usize> Deserialize<'de>
    for BoundedStringVec<MAX_ITEMS, MAX_BYTES>
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        struct Visitor<const MAX_ITEMS: usize, const MAX_BYTES: usize>;

        impl<'de, const MAX_ITEMS: usize, const MAX_BYTES: usize> serde::de::Visitor<'de>
            for Visitor<MAX_ITEMS, MAX_BYTES>
        {
            type Value = BoundedStringVec<MAX_ITEMS, MAX_BYTES>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a bounded string sequence")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where A: serde::de::SeqAccess<'de> {
                let mut values = Vec::new();
                while values.len() < MAX_ITEMS {
                    let Some(value) = sequence.next_element::<String>()? else {
                        return Ok(BoundedStringVec(values));
                    };
                    if value.is_empty() || value.len() > MAX_BYTES {
                        return Err(serde::de::Error::custom(format!(
                            "string entries must be 1..={MAX_BYTES} bytes"
                        )));
                    }
                    values.push(value);
                }

                if sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "sequence exceeds maximum of {MAX_ITEMS} entries"
                    )));
                }
                Ok(BoundedStringVec(values))
            }
        }

        deserializer.deserialize_seq(Visitor::<MAX_ITEMS, MAX_BYTES>)
    }
}

struct BoundedStringMap<
    const MAX_ENTRIES: usize,
    const MAX_VALUES: usize,
    const MAX_KEY_BYTES: usize,
    const MAX_VALUE_BYTES: usize,
>(HashMap<String, Vec<String>>);

impl<
    'de,
    const MAX_ENTRIES: usize,
    const MAX_VALUES: usize,
    const MAX_KEY_BYTES: usize,
    const MAX_VALUE_BYTES: usize,
> Deserialize<'de> for BoundedStringMap<MAX_ENTRIES, MAX_VALUES, MAX_KEY_BYTES, MAX_VALUE_BYTES>
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        struct Visitor<
            const MAX_ENTRIES: usize,
            const MAX_VALUES: usize,
            const MAX_KEY_BYTES: usize,
            const MAX_VALUE_BYTES: usize,
        >;

        impl<
            'de,
            const MAX_ENTRIES: usize,
            const MAX_VALUES: usize,
            const MAX_KEY_BYTES: usize,
            const MAX_VALUE_BYTES: usize,
        > serde::de::Visitor<'de>
            for Visitor<MAX_ENTRIES, MAX_VALUES, MAX_KEY_BYTES, MAX_VALUE_BYTES>
        {
            type Value = BoundedStringMap<MAX_ENTRIES, MAX_VALUES, MAX_KEY_BYTES, MAX_VALUE_BYTES>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a bounded string map")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where A: serde::de::MapAccess<'de> {
                let mut values = HashMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.len() >= MAX_ENTRIES {
                        return Err(serde::de::Error::custom(format!(
                            "map exceeds maximum of {MAX_ENTRIES} entries"
                        )));
                    }
                    if key.is_empty() || key.len() > MAX_KEY_BYTES {
                        return Err(serde::de::Error::custom(format!(
                            "map keys must be 1..={MAX_KEY_BYTES} bytes"
                        )));
                    }
                    let BoundedStringVec(entry_values) =
                        map.next_value::<BoundedStringVec<MAX_VALUES, MAX_VALUE_BYTES>>()?;
                    if values.insert(key, entry_values).is_some() {
                        return Err(serde::de::Error::custom(
                            "permission maps must not contain duplicate keys",
                        ));
                    }
                }
                Ok(BoundedStringMap(values))
            }
        }

        deserializer
            .deserialize_map(Visitor::<MAX_ENTRIES, MAX_VALUES, MAX_KEY_BYTES, MAX_VALUE_BYTES>)
    }
}

fn deserialize_scope_strings<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where D: Deserializer<'de> {
    Ok(BoundedStringVec::<MAX_SCOPE_STRINGS, MAX_SCOPE_TEXT_BYTES>::deserialize(deserializer)?.0)
}

fn deserialize_resolved_permissions<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error>
where D: Deserializer<'de> {
    let value = Option::<BoundedStringVec<MAX_SCOPE_VALUES, MAX_SCOPE_TEXT_BYTES>>::deserialize(
        deserializer,
    )?;
    Ok(value.map(|permissions| permissions.0))
}

fn deserialize_selected_resources<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where D: Deserializer<'de> {
    Ok(
        BoundedStringVec::<MAX_SELECTED_RESOURCES, MAX_SCOPE_KEY_BYTES>::deserialize(deserializer)?
            .0,
    )
}

fn deserialize_resource_permissions<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, Vec<String>>, D::Error>
where D: Deserializer<'de> {
    Ok(BoundedStringMap::<
        MAX_SCOPE_MAP_ENTRIES,
        MAX_SCOPE_VALUES,
        MAX_SCOPE_KEY_BYTES,
        MAX_SCOPE_TEXT_BYTES,
    >::deserialize(deserializer)?
    .0)
}

fn deserialize_org_permissions<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, Vec<String>>, D::Error>
where D: Deserializer<'de> {
    deserialize_resource_permissions(deserializer)
}

fn deserialize_bounded_optional_identifier<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where D: Deserializer<'de> {
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(value) = &value
        && (value.is_empty() || value.len() > MAX_SCOPE_KEY_BYTES)
    {
        return Err(D::Error::custom(format!(
            "identifiers must be 1..={MAX_SCOPE_KEY_BYTES} bytes"
        )));
    }
    Ok(value)
}
