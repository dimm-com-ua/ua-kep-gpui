//! What is inside an ASiC container, for showing it as a tree.
//!
//! This only lists and unpacks. Whether signatures match is decided in [`super::verify`],
//! so files can be looked at even when the kind of signature is not supported.
use super::{Error, Result, files::MAX_FILE, verify};
use encoding_rs::IBM866;
use std::{
    io::{Cursor, Read},
    sync::Arc,
};
use zip::ZipArchive;

const MAX_ENTRIES: usize = 2000;
const MAX_DEPTH: usize = 3;

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub name: String,
    /// Absent for folders.
    pub data: Option<Arc<Vec<u8>>>,
    /// Files of a folder, or of a container inside this one.
    pub children: Vec<Node>,
    /// Signatures and descriptions, not documents.
    pub service: bool,
}

/// Read a container. The sizes in it are not trusted, unpacking stops at a common limit.
pub fn read(bytes: &[u8]) -> Result<Vec<Node>> {
    read_level(bytes, &mut { MAX_FILE }, 1)
}

fn read_level(bytes: &[u8], left: &mut u64, depth: usize) -> Result<Vec<Node>> {
    let damaged = |_| Error::Damaged("архів".into());
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(damaged)?;
    if zip.len() > MAX_ENTRIES {
        return Err(Error::TooLarge);
    }
    let mut root = Node::default();
    for index in 0..zip.len() {
        let file = zip.by_index(index).map_err(damaged)?;
        let raw = file.name_raw().to_vec();
        let path = match String::from_utf8(raw) {
            Ok(path) => path,
            // Older Windows archivers.
            Err(e) => IBM866.decode(e.as_bytes()).0.into_owned(),
        };
        let folder = file.is_dir();
        let mut data = vec![];
        if !folder {
            file.take(*left + 1).read_to_end(&mut data).map_err(|_| Error::Damaged(path.clone()))?;
            *left = left.checked_sub(data.len() as u64).ok_or(Error::TooLarge)?;
        }
        // Names are only shown. Saving asks for a place and cleans the name.
        let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty() && *p != ".").collect();
        let Some((name, folders)) = parts.split_last() else { continue };
        let service = parts[0] == "META-INF" || path == "mimetype";
        let mut place = &mut root;
        for part in folders.iter().chain(folder.then_some(name)) {
            place = enter(place, part, service);
        }
        if !folder {
            let nested = depth < MAX_DEPTH
                && matches!(verify::detect(&data), Some(ua_kep::Format::AsicE | ua_kep::Format::AsicS));
            let children =
                if nested { read_level(&data, left, depth + 1).unwrap_or_default() } else { vec![] };
            let data = Some(Arc::new(data));
            place.children.push(Node { name: (*name).to_owned(), data, children, service });
        }
    }
    sort(&mut root.children);
    Ok(root.children)
}

fn enter<'a>(place: &'a mut Node, name: &str, service: bool) -> &'a mut Node {
    let found = place.children.iter().position(|n| n.data.is_none() && n.name == name);
    let index = found.unwrap_or_else(|| {
        place.children.push(Node { name: name.into(), service, ..Node::default() });
        place.children.len() - 1
    });
    &mut place.children[index]
}

/// Documents first, then what serves them. Folders go before files.
fn sort(nodes: &mut [Node]) {
    nodes.sort_by_key(|n| (n.service, n.data.is_some(), n.name.to_lowercase()));
    nodes.iter_mut().for_each(|n| sort(&mut n.children));
}

/// A line of the tree. The index counts all nodes from the top, also the hidden ones.
pub struct Line<'a> {
    pub index: usize,
    pub depth: usize,
    pub node: &'a Node,
}

pub fn lines<'a>(nodes: &'a [Node], is_closed: &dyn Fn(usize) -> bool) -> Vec<Line<'a>> {
    fn walk<'a>(
        nodes: &'a [Node],
        depth: usize,
        visible: bool,
        next: &mut usize,
        is_closed: &dyn Fn(usize) -> bool,
        lines: &mut Vec<Line<'a>>,
    ) {
        for node in nodes {
            let index = *next;
            *next += 1;
            if visible {
                lines.push(Line { index, depth, node });
            }
            walk(&node.children, depth + 1, visible && !is_closed(index), next, is_closed, lines);
        }
    }
    let mut lines = vec![];
    walk(nodes, 0, true, &mut 0, is_closed, &mut lines);
    lines
}

/// The document to show first.
pub fn first_document(nodes: &[Node]) -> Option<usize> {
    let all = lines(nodes, &|_| false);
    all.iter().find(|l| l.node.data.is_some() && !l.node.service).map(|l| l.index)
}

#[cfg(test)]
pub fn sample(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};
    let mut zip = ZipWriter::new(Cursor::new(vec![]));
    for (name, data) in files {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zip.start_file(*name, options).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;
    use ua_kep::asice::{Document, Package};

    const MIME: (&str, &[u8]) = ("mimetype", b"application/vnd.etsi.asic-e+zip");

    fn show(nodes: &[Node]) -> Vec<String> {
        let line = |l: &Line| format!("{}{}", " ".repeat(l.depth), l.node.name);
        lines(nodes, &|_| false).iter().map(line).collect()
    }

    #[test]
    fn shows_every_file_of_a_signed_container() {
        let docs = ["b.txt", "a.pdf", "c.xml"].map(|name| Document {
            name: name.into(),
            mime: "text/plain".into(),
            data: name.into(),
        });
        let package = Package::sign_many(docs.to_vec(), &testing::seller()).unwrap().to_bytes().unwrap();
        let nodes = read(&package).unwrap();
        assert_eq!(show(&nodes)[..4], ["a.pdf", "b.txt", "c.xml", "META-INF"]);
        assert_eq!(nodes[1].data.as_ref().unwrap().as_slice(), b"b.txt");
        assert!(nodes[3].service && nodes[3].children.len() == 2);
        assert_eq!(first_document(&nodes), Some(0));
    }

    #[test]
    fn keeps_folders_and_containers_inside() {
        let inner = sample(&[MIME, ("лист.txt", b"x"), ("META-INF/signatures.xml", b"<a/>")]);
        let outer = sample(&[
            MIME,
            ("META-INF/signatures.xml", b"<a/>"),
            ("додатки/акт.txt", b"1"),
            ("додатки/ще/план.txt", b"2"),
            ("вкладений.asice", &inner),
        ]);
        let nodes = read(&outer).unwrap();
        assert_eq!(
            show(&nodes),
            [
                "додатки",
                " ще",
                "  план.txt",
                " акт.txt",
                "вкладений.asice",
                " лист.txt",
                " META-INF",
                "  signatures.xml",
                " mimetype",
                "META-INF",
                " signatures.xml",
                "mimetype"
            ]
        );
        // Closing a folder hides its files and keeps the numbers of the others.
        let closed = lines(&nodes, &|i| i == 0);
        assert_eq!((closed[1].index, closed[1].node.name.as_str()), (4, "вкладений.asice"));
        assert_eq!(first_document(&nodes), Some(2));
    }

    #[test]
    fn stops_at_the_limit() {
        let zip = sample(&[("a", &[0; 600]), ("b", &[0; 600])]);
        assert!(matches!(read_level(&zip, &mut 1000, 1), Err(Error::TooLarge)));
        assert!(read(b"PK\x03\x04 broken").is_err());
    }
}
