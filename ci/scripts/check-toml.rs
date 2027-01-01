#![forbid(unsafe_code)]
// Validate every tracked *.toml file with a pure-Rust TOML parser (I29-B).
// Pure-Rust port of check-toml.sh: no Python runtime is used. A parse error
// reports the file name only; values and parser messages are never emitted.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::rc::Rc;

fn repo_root() -> PathBuf {
    if let Some(value) = env::var_os("JARVIS_REPO_ROOT") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(value) = env::var_os("RUST_SCRIPT_PATH") {
        if !value.is_empty() {
            let path = PathBuf::from(value);
            if let Some(root) = path
                .parent()
                .and_then(|parent| parent.parent())
                .and_then(|parent| parent.parent())
            {
                return root.to_path_buf();
            }
        }
    }
    let compiled = Path::new(file!());
    if compiled.is_absolute() {
        if let Some(root) = compiled
            .parent()
            .and_then(|parent| parent.parent())
            .and_then(|parent| parent.parent())
        {
            return root.to_path_buf();
        }
    }
    if let Ok(cwd) = env::current_dir() {
        let mut cursor: Option<&Path> = Some(cwd.as_path());
        while let Some(dir) = cursor {
            if dir.join(".git").exists()
                || (dir.join("ci").join("scripts").is_dir() && dir.join("Makefile").is_file())
            {
                return dir.to_path_buf();
            }
            cursor = dir.parent();
        }
        return cwd;
    }
    PathBuf::from(".")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TableState {
    Root,
    Implicit,
    Explicit,
    Dotted,
    Inline,
}

type TableRef = Rc<RefCell<Table>>;

struct Table {
    entries: BTreeMap<String, Entry>,
    state: TableState,
}

enum Entry {
    Table(TableRef),
    ArrayTables(Vec<TableRef>),
    Value,
}

enum ParsedValue {
    Table(TableRef),
    Other,
}

fn new_table(state: TableState) -> TableRef {
    Rc::new(RefCell::new(Table {
        entries: BTreeMap::new(),
        state,
    }))
}

fn resolve_header(root: &TableRef, path: &[String], is_array: bool) -> Result<TableRef, ()> {
    if path.is_empty() {
        return Err(());
    }
    let mut table = root.clone();
    for part in &path[..path.len() - 1] {
        let next = {
            let current = table.borrow();
            match current.entries.get(part) {
                None => None,
                Some(Entry::Table(child)) => {
                    if child.borrow().state == TableState::Inline {
                        return Err(());
                    }
                    Some(child.clone())
                }
                Some(Entry::ArrayTables(elements)) => {
                    let last = elements.last().ok_or(())?;
                    Some(last.clone())
                }
                Some(Entry::Value) => return Err(()),
            }
        };
        match next {
            Some(child) => table = child,
            None => {
                let child = new_table(TableState::Implicit);
                table
                    .borrow_mut()
                    .entries
                    .insert(part.clone(), Entry::Table(child.clone()));
                table = child;
            }
        }
    }
    let final_part = &path[path.len() - 1];
    if is_array {
        enum ArrayAction {
            New,
            Append,
            Invalid,
        }
        let action = {
            let current = table.borrow();
            match current.entries.get(final_part) {
                None => ArrayAction::New,
                Some(Entry::ArrayTables(_)) => ArrayAction::Append,
                Some(_) => ArrayAction::Invalid,
            }
        };
        let element = new_table(TableState::Explicit);
        match action {
            ArrayAction::New => {
                table.borrow_mut().entries.insert(
                    final_part.clone(),
                    Entry::ArrayTables(vec![element.clone()]),
                );
                Ok(element)
            }
            ArrayAction::Append => {
                let mut current = table.borrow_mut();
                match current.entries.get_mut(final_part) {
                    Some(Entry::ArrayTables(elements)) => {
                        elements.push(element.clone());
                        Ok(element)
                    }
                    _ => Err(()),
                }
            }
            ArrayAction::Invalid => Err(()),
        }
    } else {
        enum TableAction {
            New,
            Promote(TableRef),
            Invalid,
        }
        let action = {
            let current = table.borrow();
            match current.entries.get(final_part) {
                None => TableAction::New,
                Some(Entry::Table(child)) => {
                    if child.borrow().state == TableState::Implicit {
                        TableAction::Promote(child.clone())
                    } else {
                        TableAction::Invalid
                    }
                }
                Some(_) => TableAction::Invalid,
            }
        };
        match action {
            TableAction::New => {
                let target = new_table(TableState::Explicit);
                table
                    .borrow_mut()
                    .entries
                    .insert(final_part.clone(), Entry::Table(target.clone()));
                Ok(target)
            }
            TableAction::Promote(target) => {
                target.borrow_mut().state = TableState::Explicit;
                Ok(target)
            }
            TableAction::Invalid => Err(()),
        }
    }
}

fn assign_key(table: &TableRef, path: &[String], value: ParsedValue) -> Result<(), ()> {
    if path.is_empty() {
        return Err(());
    }
    let mut current = table.clone();
    for part in &path[..path.len() - 1] {
        let next = {
            let borrowed = current.borrow();
            match borrowed.entries.get(part) {
                None => None,
                Some(Entry::Table(child)) => {
                    let mut child_mut = child.borrow_mut();
                    match child_mut.state {
                        TableState::Implicit | TableState::Dotted => {
                            child_mut.state = TableState::Dotted;
                            drop(child_mut);
                            Some(child.clone())
                        }
                        _ => return Err(()),
                    }
                }
                Some(_) => return Err(()),
            }
        };
        match next {
            Some(child) => current = child,
            None => {
                let child = new_table(TableState::Dotted);
                current
                    .borrow_mut()
                    .entries
                    .insert(part.clone(), Entry::Table(child.clone()));
                current = child;
            }
        }
    }
    let final_part = &path[path.len() - 1];
    {
        let borrowed = current.borrow();
        if borrowed.entries.contains_key(final_part) {
            return Err(());
        }
    }
    let entry = match value {
        ParsedValue::Table(child) => Entry::Table(child),
        ParsedValue::Other => Entry::Value,
    };
    current
        .borrow_mut()
        .entries
        .insert(final_part.clone(), entry);
    Ok(())
}

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Parser {
            data: text.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.data.get(self.pos + offset).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.peek() {
            if byte == b' ' || byte == b'\t' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_comment(&mut self) -> Result<(), ()> {
        if self.peek() != Some(b'#') {
            return Err(());
        }
        self.pos += 1;
        while let Some(byte) = self.peek() {
            if byte == b'\n' {
                break;
            }
            if byte == b'\r' {
                if self.peek_at(1) == Some(b'\n') {
                    break;
                }
                return Err(());
            }
            if (byte < 0x20 && byte != b'\t') || byte == 0x7f {
                return Err(());
            }
            self.pos += 1;
        }
        Ok(())
    }

    fn consume_newline(&mut self) -> Result<bool, ()> {
        match self.peek() {
            Some(b'\n') => {
                self.pos += 1;
                Ok(true)
            }
            Some(b'\r') => {
                if self.peek_at(1) == Some(b'\n') {
                    self.pos += 2;
                    Ok(true)
                } else {
                    Err(())
                }
            }
            _ => Ok(false),
        }
    }

    fn skip_ws_newlines(&mut self) -> Result<(), ()> {
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'#') => self.skip_comment()?,
                Some(b'\n') => self.pos += 1,
                Some(b'\r') => {
                    if self.peek_at(1) == Some(b'\n') {
                        self.pos += 2;
                    } else {
                        return Err(());
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn consume_line_end(&mut self) -> Result<(), ()> {
        self.skip_ws();
        if self.peek() == Some(b'#') {
            self.skip_comment()?;
        }
        if self.peek().is_none() {
            return Ok(());
        }
        if self.consume_newline()? {
            return Ok(());
        }
        Err(())
    }

    fn parse(&mut self) -> Result<(), ()> {
        let root = new_table(TableState::Root);
        let mut current = root.clone();
        loop {
            self.skip_ws_newlines()?;
            if self.peek().is_none() {
                break;
            }
            if self.peek() == Some(b'[') {
                current = self.parse_header(&root)?;
            } else {
                let path = self.parse_key_path()?;
                self.skip_ws();
                if self.peek() != Some(b'=') {
                    return Err(());
                }
                self.pos += 1;
                self.skip_ws();
                let value = self.parse_value()?;
                assign_key(&current, &path, value)?;
            }
            self.consume_line_end()?;
        }
        Ok(())
    }

    fn parse_header(&mut self, root: &TableRef) -> Result<TableRef, ()> {
        let is_array = self.peek_at(1) == Some(b'[');
        if is_array {
            self.pos += 2;
        } else {
            self.pos += 1;
        }
        self.skip_ws();
        let path = self.parse_key_path()?;
        self.skip_ws();
        if is_array {
            if self.peek() != Some(b']') || self.peek_at(1) != Some(b']') {
                return Err(());
            }
            self.pos += 2;
        } else {
            if self.peek() != Some(b']') {
                return Err(());
            }
            self.pos += 1;
        }
        resolve_header(root, &path, is_array)
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, ()> {
        let mut parts = vec![self.parse_key_part()?];
        loop {
            self.skip_ws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
                self.skip_ws();
                parts.push(self.parse_key_part()?);
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_key_part(&mut self) -> Result<String, ()> {
        match self.peek() {
            Some(b'"') => {
                if self.peek_at(1) == Some(b'"') && self.peek_at(2) == Some(b'"') {
                    return Err(());
                }
                self.parse_basic_string()
            }
            Some(b'\'') => {
                if self.peek_at(1) == Some(b'\'') && self.peek_at(2) == Some(b'\'') {
                    return Err(());
                }
                self.parse_literal_string()
            }
            Some(first) if is_bare_key_byte(first) => {
                let start = self.pos;
                while let Some(byte) = self.peek() {
                    if is_bare_key_byte(byte) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                String::from_utf8(self.data[start..self.pos].to_vec()).map_err(|_| ())
            }
            _ => Err(()),
        }
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ()> {
        match self.peek() {
            Some(b'"') | Some(b'\'') => {
                let _ = self.parse_string()?;
                Ok(ParsedValue::Other)
            }
            Some(b'[') => {
                self.parse_array()?;
                Ok(ParsedValue::Other)
            }
            Some(b'{') => {
                let table = self.parse_inline_table()?;
                Ok(ParsedValue::Table(table))
            }
            Some(_) => {
                self.parse_scalar()?;
                Ok(ParsedValue::Other)
            }
            None => Err(()),
        }
    }

    fn parse_array(&mut self) -> Result<(), ()> {
        self.pos += 1;
        loop {
            self.skip_ws_newlines()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(());
            }
            let _ = self.parse_value()?;
            self.skip_ws_newlines()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<TableRef, ()> {
        self.pos += 1;
        let table = new_table(TableState::Inline);
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(table);
        }
        loop {
            self.skip_ws();
            let path = self.parse_key_path()?;
            self.skip_ws();
            if self.peek() != Some(b'=') {
                return Err(());
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.parse_value()?;
            assign_key(&table, &path, value)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err(());
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(table);
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() == Some(b'"') {
            if self.peek_at(1) == Some(b'"') && self.peek_at(2) == Some(b'"') {
                self.parse_multiline_basic()
            } else {
                self.parse_basic_string()
            }
        } else if self.peek() == Some(b'\'') {
            if self.peek_at(1) == Some(b'\'') && self.peek_at(2) == Some(b'\'') {
                self.parse_multiline_literal()
            } else {
                self.parse_literal_string()
            }
        } else {
            Err(())
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let byte = match self.peek() {
                Some(value) => value,
                None => return Err(()),
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                }
                b'\n' | b'\r' => return Err(()),
                control if (control < 0x20 && control != b'\t') || control == 0x7f => {
                    return Err(())
                }
                _ => {
                    out.push(byte);
                    self.pos += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }

    fn parse_literal_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'\'') {
            return Err(());
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let byte = match self.peek() {
                Some(value) => value,
                None => return Err(()),
            };
            match byte {
                b'\'' => {
                    self.pos += 1;
                    break;
                }
                b'\n' | b'\r' => return Err(()),
                control if (control < 0x20 && control != b'\t') || control == 0x7f => {
                    return Err(())
                }
                _ => {
                    out.push(byte);
                    self.pos += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }

    fn parse_multiline_basic(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') || self.peek_at(1) != Some(b'"') || self.peek_at(2) != Some(b'"')
        {
            return Err(());
        }
        self.pos += 3;
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        } else if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            self.pos += 2;
        }
        let mut out = Vec::new();
        loop {
            let byte = match self.peek() {
                Some(value) => value,
                None => return Err(()),
            };
            match byte {
                b'"' => {
                    let mut run = 0usize;
                    while self.peek_at(run) == Some(b'"') {
                        run += 1;
                    }
                    if run >= 3 {
                        if run <= 5 {
                            for _ in 0..(run - 3) {
                                out.push(b'"');
                            }
                            self.pos += run;
                        } else {
                            self.pos += 3;
                        }
                        break;
                    }
                    for _ in 0..run {
                        out.push(b'"');
                    }
                    self.pos += run;
                }
                b'\\' => {
                    self.pos += 1;
                    let mut probe = self.pos;
                    while probe < self.data.len()
                        && (self.data[probe] == b' ' || self.data[probe] == b'\t')
                    {
                        probe += 1;
                    }
                    let newline_len = if probe < self.data.len() && self.data[probe] == b'\n' {
                        1
                    } else if probe + 1 < self.data.len()
                        && self.data[probe] == b'\r'
                        && self.data[probe + 1] == b'\n'
                    {
                        2
                    } else {
                        0
                    };
                    if newline_len > 0 {
                        self.pos = probe + newline_len;
                        loop {
                            if self.pos >= self.data.len() {
                                break;
                            }
                            match self.data[self.pos] {
                                b' ' | b'\t' | b'\n' => self.pos += 1,
                                b'\r'
                                    if self.pos + 1 < self.data.len()
                                        && self.data[self.pos + 1] == b'\n' =>
                                {
                                    self.pos += 2;
                                }
                                _ => break,
                            }
                        }
                    } else {
                        self.parse_escape(&mut out)?;
                    }
                }
                b'\n' => {
                    out.push(b'\n');
                    self.pos += 1;
                }
                b'\r' => {
                    if self.peek_at(1) == Some(b'\n') {
                        out.push(b'\r');
                        out.push(b'\n');
                        self.pos += 2;
                    } else {
                        return Err(());
                    }
                }
                control if (control < 0x20 && control != b'\t') || control == 0x7f => {
                    return Err(())
                }
                _ => {
                    out.push(byte);
                    self.pos += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }

    fn parse_multiline_literal(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'\'')
            || self.peek_at(1) != Some(b'\'')
            || self.peek_at(2) != Some(b'\'')
        {
            return Err(());
        }
        self.pos += 3;
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        } else if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            self.pos += 2;
        }
        let mut out = Vec::new();
        loop {
            let byte = match self.peek() {
                Some(value) => value,
                None => return Err(()),
            };
            match byte {
                b'\'' => {
                    let mut run = 0usize;
                    while self.peek_at(run) == Some(b'\'') {
                        run += 1;
                    }
                    if run >= 3 {
                        if run <= 5 {
                            for _ in 0..(run - 3) {
                                out.push(b'\'');
                            }
                            self.pos += run;
                        } else {
                            self.pos += 3;
                        }
                        break;
                    }
                    for _ in 0..run {
                        out.push(b'\'');
                    }
                    self.pos += run;
                }
                b'\n' => {
                    out.push(b'\n');
                    self.pos += 1;
                }
                b'\r' => {
                    if self.peek_at(1) == Some(b'\n') {
                        out.push(b'\r');
                        out.push(b'\n');
                        self.pos += 2;
                    } else {
                        return Err(());
                    }
                }
                control if (control < 0x20 && control != b'\t') || control == 0x7f => {
                    return Err(())
                }
                _ => {
                    out.push(byte);
                    self.pos += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }

    fn parse_escape(&mut self, out: &mut Vec<u8>) -> Result<(), ()> {
        let byte = match self.peek() {
            Some(value) => value,
            None => return Err(()),
        };
        self.pos += 1;
        match byte {
            b'b' => out.push(0x08),
            b't' => out.push(b'\t'),
            b'n' => out.push(b'\n'),
            b'f' => out.push(0x0c),
            b'r' => out.push(b'\r'),
            b'"' => out.push(b'"'),
            b'\\' => out.push(b'\\'),
            b'u' => {
                let codepoint = self.parse_unicode_escape(4)?;
                push_codepoint(out, codepoint)?;
            }
            b'U' => {
                let codepoint = self.parse_unicode_escape(8)?;
                push_codepoint(out, codepoint)?;
            }
            _ => return Err(()),
        }
        Ok(())
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<u32, ()> {
        let mut value = 0u32;
        for _ in 0..digits {
            let byte = match self.peek() {
                Some(byte) => byte,
                None => return Err(()),
            };
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a') + 10,
                b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return Err(()),
            };
            value = (value << 4) | digit;
            self.pos += 1;
        }
        Ok(value)
    }

    fn parse_scalar(&mut self) -> Result<(), ()> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if is_scalar_delimiter(byte) {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(());
        }
        if self.pos - start == 10 {
            let date_shape = self.data[start + 4] == b'-' && self.data[start + 7] == b'-';
            if date_shape && self.peek() == Some(b' ') {
                let after = self.pos + 1;
                if after + 2 < self.data.len()
                    && self.data[after].is_ascii_digit()
                    && self.data[after + 1].is_ascii_digit()
                    && self.data[after + 2] == b':'
                {
                    self.pos = after;
                    while let Some(byte) = self.peek() {
                        if is_scalar_delimiter(byte) {
                            break;
                        }
                        self.pos += 1;
                    }
                }
            }
        }
        let token = &self.data[start..self.pos];
        if validate_scalar(token) {
            Ok(())
        } else {
            Err(())
        }
    }
}

fn is_bare_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_scalar_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\n' | b'\r' | b'#' | b',' | b']' | b'}'
    )
}

fn push_codepoint(out: &mut Vec<u8>, codepoint: u32) -> Result<(), ()> {
    let ch = char::from_u32(codepoint).ok_or(())?;
    let mut buffer = [0u8; 4];
    let encoded = ch.encode_utf8(&mut buffer);
    out.extend_from_slice(encoded.as_bytes());
    Ok(())
}

fn validate_scalar(token: &[u8]) -> bool {
    if token == b"true" || token == b"false" {
        return true;
    }
    if validate_datetime(token) {
        return true;
    }
    validate_number(token)
}

fn validate_datetime(token: &[u8]) -> bool {
    if token.len() >= 8 && token[2] == b':' && token[5] == b':' {
        return match parse_time_core(token) {
            Some(end) => end == token.len(),
            None => false,
        };
    }
    if token.len() >= 10
        && token[4] == b'-'
        && token[7] == b'-'
        && validate_date(&token[..10])
    {
        if token.len() == 10 {
            return true;
        }
        let separator = token[10];
        if separator != b'T' && separator != b't' && separator != b' ' {
            return false;
        }
        let rest = &token[11..];
        if rest.is_empty() {
            return false;
        }
        let time_end = match parse_time_core(rest) {
            Some(end) => end,
            None => return false,
        };
        let tail = &rest[time_end..];
        if tail.is_empty() {
            return true;
        }
        if tail == b"Z" || tail == b"z" {
            return true;
        }
        validate_offset(tail)
    } else {
        false
    }
}

fn validate_date(bytes: &[u8]) -> bool {
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let year = match digits_value(&bytes[0..4]) {
        Some(value) => value,
        None => return false,
    };
    let month = match digits_value(&bytes[5..7]) {
        Some(value) => value,
        None => return false,
    };
    let day = match digits_value(&bytes[8..10]) {
        Some(value) => value,
        None => return false,
    };
    if year == 0 || month == 0 || month > 12 || day == 0 {
        return false;
    }
    day <= days_in_month(year, month)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_time_core(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 8 || bytes[2] != b':' || bytes[5] != b':' {
        return None;
    }
    let hour = digits_value(&bytes[0..2])?;
    let minute = digits_value(&bytes[3..5])?;
    let second = digits_value(&bytes[6..8])?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut end = 8;
    if end < bytes.len() && bytes[end] == b'.' {
        end += 1;
        let fraction_start = end;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end == fraction_start {
            return None;
        }
    }
    Some(end)
}

fn validate_offset(bytes: &[u8]) -> bool {
    if bytes.len() != 6 {
        return false;
    }
    if bytes[0] != b'+' && bytes[0] != b'-' {
        return false;
    }
    if bytes[3] != b':' {
        return false;
    }
    match (digits_value(&bytes[1..3]), digits_value(&bytes[4..6])) {
        (Some(hour), Some(minute)) => hour <= 23 && minute <= 59,
        _ => false,
    }
}

fn digits_value(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u32;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

fn validate_number(token: &[u8]) -> bool {
    if token.is_empty() {
        return false;
    }
    let body = if token[0] == b'+' || token[0] == b'-' {
        &token[1..]
    } else {
        token
    };
    if body == b"inf" || body == b"nan" {
        return true;
    }
    if token.starts_with(b"0x") {
        return token.len() > 2 && valid_digits_underscores(&token[2..], 16);
    }
    if token.starts_with(b"0o") {
        return token.len() > 2 && valid_digits_underscores(&token[2..], 8);
    }
    if token.starts_with(b"0b") {
        return token.len() > 2 && valid_digits_underscores(&token[2..], 2);
    }
    validate_decimal_number(token)
}

fn valid_digits_underscores(bytes: &[u8], base: u8) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let is_digit = |byte: u8| -> bool {
        match base {
            16 => byte.is_ascii_hexdigit(),
            10 => byte.is_ascii_digit(),
            8 => (b'0'..=b'7').contains(&byte),
            2 => byte == b'0' || byte == b'1',
            _ => false,
        }
    };
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'_' {
            if index == 0 || index + 1 >= bytes.len() {
                return false;
            }
            if !is_digit(bytes[index - 1]) || !is_digit(bytes[index + 1]) {
                return false;
            }
        } else if !is_digit(byte) {
            return false;
        }
    }
    true
}

fn valid_decimal_part(bytes: &[u8]) -> bool {
    if !valid_digits_underscores(bytes, 10) {
        return false;
    }
    if bytes[0] == b'0' && bytes.len() > 1 {
        return false;
    }
    true
}

fn validate_decimal_number(token: &[u8]) -> bool {
    let start = if token[0] == b'+' || token[0] == b'-' {
        1
    } else {
        0
    };
    if start >= token.len() {
        return false;
    }
    let rest = &token[start..];
    let (mantissa, exponent) = match rest.iter().position(|&b| b == b'e' || b == b'E') {
        Some(index) => (&rest[..index], Some(&rest[index + 1..])),
        None => (rest, None),
    };
    let (integer_part, fraction_part) = match mantissa.iter().position(|&b| b == b'.') {
        Some(index) => (&mantissa[..index], Some(&mantissa[index + 1..])),
        None => (mantissa, None),
    };
    if !valid_decimal_part(integer_part) {
        return false;
    }
    if let Some(fraction) = fraction_part {
        if fraction.is_empty() || !valid_digits_underscores(fraction, 10) {
            return false;
        }
    }
    if let Some(exponent) = exponent {
        let exponent_body = if !exponent.is_empty() && (exponent[0] == b'+' || exponent[0] == b'-')
        {
            &exponent[1..]
        } else {
            exponent
        };
        if exponent_body.is_empty() || !valid_digits_underscores(exponent_body, 10) {
            return false;
        }
    }
    true
}

fn main() -> ExitCode {
    let repo = repo_root();
    let git_output = Command::new("git")
        .current_dir(&repo)
        .args(["ls-files", "-z", "*.toml"])
        .output();
    let git_output = match git_output {
        Ok(output) if output.status.success() => output,
        _ => {
            eprintln!("FAIL: git ls-files -z '*.toml' failed");
            return ExitCode::from(1);
        }
    };
    let files: Vec<OsString> = git_output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| {
            #[cfg(unix)]
            {
                OsString::from_vec(part.to_vec())
            }
            #[cfg(not(unix))]
            {
                OsString::from(String::from_utf8_lossy(part).into_owned())
            }
        })
        .collect();
    if files.is_empty() {
        eprintln!("FAIL: no tracked *.toml files to check");
        return ExitCode::from(1);
    }

    let mut ok = 0usize;
    let mut failed = 0usize;
    for file in &files {
        let relative = Path::new(file);
        let full_path = repo.join(relative);
        let valid = match fs::read(&full_path) {
            Ok(bytes) => match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    let mut parser = Parser::new(text);
                    parser.parse().is_ok()
                }
                Err(_) => false,
            },
            Err(_) => false,
        };
        if valid {
            ok += 1;
        } else {
            eprintln!("{}", relative.display());
            failed += 1;
        }
    }
    println!("check-toml: ok={ok} fail={failed}");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
