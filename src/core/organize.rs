//! Folders, tags and search: how stored documents are arranged on screen.
//!
//! A document knows the id of its folder. The list of folders is a separate encrypted
//! file, so renaming or moving a folder does not touch the documents in it.
use super::library::Document;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub parent: Option<Uuid>,
}

/// All folders. A folder with an unknown parent is shown at the top.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folders(pub Vec<Folder>);

impl Folders {
    pub fn get(&self, id: Uuid) -> Option<&Folder> {
        self.0.iter().find(|f| f.id == id)
    }

    /// The parent, if it exists. Two computers could have moved folders into each other:
    /// then one folder of the circle is shown at the top, so none of them disappears.
    pub fn parent(&self, folder: &Folder) -> Option<Uuid> {
        let up = |f: &Folder| f.parent.and_then(|p| self.get(p));
        let first = up(folder)?;
        let mut smallest = folder.id;
        let mut next = Some(first);
        for _ in 0..self.0.len() {
            match next {
                Some(f) if f.id == folder.id => return (smallest != folder.id).then_some(first.id),
                Some(f) => {
                    smallest = smallest.min(f.id);
                    next = up(f);
                }
                None => break,
            }
        }
        Some(first.id)
    }

    /// The folder itself and everything above it, starting from the top.
    fn chain(&self, id: Uuid) -> Vec<&Folder> {
        let mut chain: Vec<&Folder> = vec![];
        let mut next = self.get(id);
        while let Some(folder) = next {
            chain.push(folder);
            next = self.parent(folder).and_then(|p| self.get(p));
        }
        chain.reverse();
        chain
    }

    pub fn path(&self, id: Uuid) -> String {
        self.chain(id).iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join(" / ")
    }

    /// Whether `id` is `outer` or lies somewhere in it.
    pub fn is_inside(&self, id: Uuid, outer: Uuid) -> bool {
        self.chain(id).iter().any(|f| f.id == outer)
    }

    /// Folders directly in `parent`, by name.
    pub fn children(&self, parent: Option<Uuid>) -> Vec<&Folder> {
        let mut children: Vec<_> = self.0.iter().filter(|f| self.parent(f) == parent).collect();
        children.sort_by_key(|f| f.name.to_lowercase());
        children
    }

    /// Every folder with its path, in the order of the tree.
    pub fn paths(&self) -> Vec<(Uuid, String)> {
        let mut paths: Vec<_> = self.0.iter().map(|f| (f.id, self.path(f.id))).collect();
        paths.sort_by_key(|(_, path)| path.to_lowercase());
        paths
    }
}

/// A line of the document list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Row {
    /// `count` includes documents in the folders inside.
    Folder {
        folder: Folder,
        depth: usize,
        count: usize,
        open: bool,
    },
    Document {
        document: Document,
        depth: usize,
    },
}

pub fn tree(documents: &[Document], folders: &Folders, closed: &HashSet<Uuid>) -> Vec<Row> {
    fn walk(
        parent: Option<Uuid>,
        depth: usize,
        (documents, folders, closed): (&[Document], &Folders, &HashSet<Uuid>),
        rows: &mut Vec<Row>,
    ) {
        for folder in folders.children(parent) {
            let inside = |d: &&Document| d.folder.is_some_and(|f| folders.is_inside(f, folder.id));
            let open = !closed.contains(&folder.id);
            let count = documents.iter().filter(inside).count();
            rows.push(Row::Folder { folder: folder.clone(), depth, count, open });
            if open {
                walk(Some(folder.id), depth + 1, (documents, folders, closed), rows);
            }
        }
        let here = |d: &&Document| d.folder.filter(|f| folders.get(*f).is_some()) == parent;
        rows.extend(documents.iter().filter(here).map(|d| Row::Document { document: d.clone(), depth }));
    }
    let mut rows = vec![];
    walk(None, 0, (documents, folders, closed), &mut rows);
    rows
}

/// Every word must be in the name or in a tag. A word with `#` looks only at the start of tags.
/// Tags from `chosen` must all be present.
pub fn matches(document: &Document, query: &str, chosen: &HashSet<String>) -> bool {
    let name = document.name.to_lowercase();
    let tags: Vec<String> = document.tags.iter().map(|t| t.to_lowercase()).collect();
    chosen.iter().all(|c| tags.contains(&c.to_lowercase()))
        && query.to_lowercase().split_whitespace().all(|word| match word.strip_prefix('#') {
            Some(tag) => tags.iter().any(|t| t.starts_with(tag) || t.split(' ').any(|w| w.starts_with(tag))),
            None => name.contains(word) || tags.iter().any(|t| t.contains(word)),
        })
}

/// All tags in use, with the number of documents.
pub fn tags(documents: &[Document]) -> BTreeMap<String, usize> {
    let mut tags = BTreeMap::new();
    for tag in documents.iter().flat_map(|d| &d.tags) {
        *tags.entry(tag.clone()).or_default() += 1;
    }
    tags
}

const MAX_NAME: usize = 100;

/// One line without extra spaces.
pub fn clean(name: &str) -> String {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    name.chars().filter(|c| !c.is_control()).take(MAX_NAME).collect()
}

/// Read what the user typed: tags separated by commas. A tag that is already used keeps
/// its spelling, so «Договір» and «договір» do not become two tags.
pub fn parse_tags(text: &str, known: &BTreeMap<String, usize>) -> Vec<String> {
    let mut tags: Vec<String> = vec![];
    for tag in text.split([',', ';', '\n']) {
        let tag = clean(tag.trim().trim_start_matches('#'));
        let same = |other: &&String| other.to_lowercase() == tag.to_lowercase();
        if !tag.is_empty() && !tags.iter().any(|t| same(&t)) {
            tags.push(known.keys().find(same).cloned().unwrap_or(tag));
        }
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;

    fn folder(n: u128, name: &str, parent: Option<u128>) -> Folder {
        Folder { id: Uuid::from_u128(n), name: name.into(), parent: parent.map(Uuid::from_u128) }
    }
    fn document(name: &str, folder: Option<u128>, tags: &[&str]) -> Document {
        Document {
            version: 2,
            id: Uuid::new_v4(),
            name: name.into(),
            created: Timestamp::UNIX_EPOCH,
            updated: Timestamp::UNIX_EPOCH,
            files: vec![],
            folder: folder.map(Uuid::from_u128),
            tags: tags.iter().map(|t| t.to_string()).collect(),
        }
    }
    fn show(rows: &[Row]) -> Vec<String> {
        let line = |r: &Row| match r {
            Row::Folder { folder, depth, count, .. } => {
                format!("{}[{}] {count}", " ".repeat(*depth), folder.name)
            }
            Row::Document { document, depth } => format!("{}{}", " ".repeat(*depth), document.name),
        };
        rows.iter().map(line).collect()
    }

    #[test]
    fn builds_a_tree_and_loses_nothing() {
        let folders = Folders(vec![
            folder(1, "Робота", None),
            folder(2, "2026", Some(1)),
            folder(3, "Дім", None),
            folder(4, "Без батька", Some(99)),
            // Moved into each other on two computers.
            folder(5, "Коло", Some(6)),
            folder(6, "Коло 2", Some(5)),
        ]);
        let documents = [
            document("a", None, &[]),
            document("b", Some(2), &[]),
            document("c", Some(99), &[]),
            document("d", Some(5), &[]),
        ];
        let rows = tree(&documents, &folders, &HashSet::new());
        for name in ["a", "b", "c", "d"] {
            assert_eq!(show(&rows).iter().filter(|r| r.trim() == name).count(), 1, "{name}: {rows:?}");
        }
        assert_eq!(rows.iter().filter(|r| matches!(r, Row::Folder { .. })).count(), 6);
        let folders = Folders(folders.0[..3].to_vec());
        let rows = tree(&documents[..2], &folders, &HashSet::new());
        assert_eq!(show(&rows), ["[Дім] 0", "[Робота] 1", " [2026] 1", "  b", "a"]);
        let rows = tree(&documents[..2], &folders, &HashSet::from([Uuid::from_u128(1)]));
        assert_eq!(show(&rows), ["[Дім] 0", "[Робота] 1", "a"]);
        assert_eq!(folders.path(Uuid::from_u128(2)), "Робота / 2026");
    }

    #[test]
    fn searches_names_and_tags() {
        let d = document("Договір оренди.pdf", None, &["Офіс", "акт звірки"]);
        let none = HashSet::new();
        for found in ["", "оренд", "ОФІС", "договір офіс", "#оф", "#звір", "договір #акт"]
        {
            assert!(matches(&d, found, &none), "{found}");
        }
        for missing in ["#договір", "дім", "договір #дім", "#фіс"] {
            assert!(!matches(&d, missing, &none), "{missing}");
        }
        assert!(matches(&d, "", &HashSet::from(["Офіс".into()])));
        assert!(!matches(&d, "", &HashSet::from(["Офіс".into(), "Дім".into()])));
    }

    #[test]
    fn reads_typed_tags() {
        let known = BTreeMap::from([("Офіс".to_string(), 1)]);
        assert_eq!(
            parse_tags(" #офіс, акт   звірки,, АКТ звірки ;дім", &known),
            ["Офіс", "акт звірки", "дім"]
        );
        assert!(parse_tags(" , #", &known).is_empty());
    }
}
