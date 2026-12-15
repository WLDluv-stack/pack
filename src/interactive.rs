use crate::archive::ArchiveEntry;
use crate::security::{format_bytes, is_os_junk, validate_safe_path};
use anyhow::{bail, Result};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{self, ClearType},
};
use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

/// Interactive terminal selector (`pack -i`).
/// Returns `Some(selected_paths)` or `None` if user cancelled.
pub fn select_entries_interactively(
    entries: &[ArchiveEntry],
    clean_os: bool,
) -> Result<Option<HashSet<PathBuf>>> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("Interactive selector (-i) requires an interactive terminal (TTY).");
    }

    let items: Vec<(PathBuf, u64)> = entries
        .iter()
        .filter(|e| !e.is_dir)
        .filter_map(|e| {
            let safe = validate_safe_path(&e.path).ok()?;
            if safe.as_os_str().is_empty() {
                return None;
            }
            if clean_os && is_os_junk(&safe) {
                return None;
            }
            Some((safe, e.uncompressed_size))
        })
        .collect();

    if items.is_empty() {
        return Ok(Some(HashSet::new()));
    }

    let mut selected = vec![false; items.len()];
    let mut cursor_idx: usize = 0;
    let mut scroll_offset: usize = 0;

    terminal::enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, terminal::EnterAlternateScreen, cursor::Hide)?;

    let res = run_selector_loop(
        &mut stdout,
        &items,
        &mut selected,
        &mut cursor_idx,
        &mut scroll_offset,
    );

    let _ = execute!(stdout, cursor::Show, terminal::LeaveAlternateScreen);
    let _ = terminal::disable_raw_mode();

    let confirmed = res?;
    if !confirmed {
        return Ok(None);
    }

    let chosen: HashSet<PathBuf> = items
        .into_iter()
        .zip(selected)
        .filter_map(|((path, _), is_sel)| if is_sel { Some(path) } else { None })
        .collect();

    Ok(Some(chosen))
}

fn run_selector_loop(
    stdout: &mut io::Stdout,
    items: &[(PathBuf, u64)],
    selected: &mut [bool],
    cursor_idx: &mut usize,
    scroll_offset: &mut usize,
) -> Result<bool> {
    loop {
        let (_, rows) = terminal::size().unwrap_or((80, 24));
        let view_height = (rows as usize).saturating_sub(5).max(5);

        if *cursor_idx < *scroll_offset {
            *scroll_offset = *cursor_idx;
        } else if *cursor_idx >= *scroll_offset + view_height {
            *scroll_offset = *cursor_idx + 1 - view_height;
        }

        execute!(
            stdout,
            cursor::MoveTo(0, 0),
            terminal::Clear(ClearType::All)
        )?;

        let sel_count = selected.iter().filter(|&&s| s).count();
        write!(
            stdout,
            "Interactive selector ({}/{} selected)\r\n",
            sel_count,
            items.len()
        )?;
        write!(
            stdout,
            "↑/↓: move | Space: toggle | a: all/none | Enter: extract | q/Esc: quit\r\n"
        )?;
        write!(stdout, "{}\r\n", "─".repeat(72))?;

        let end = (*scroll_offset + view_height).min(items.len());
        for i in *scroll_offset..end {
            let (path, size) = &items[i];
            let pointer = if i == *cursor_idx { ">" } else { " " };
            let mark = if selected[i] { "[x]" } else { "[ ]" };
            write!(
                stdout,
                "{} {} {} ({})\r\n",
                pointer,
                mark,
                path.display(),
                format_bytes(*size)
            )?;
        }

        stdout.flush()?;

        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    if *cursor_idx > 0 {
                        *cursor_idx -= 1;
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if *cursor_idx + 1 < items.len() {
                        *cursor_idx += 1;
                    }
                }
                KeyCode::Char(' ') => {
                    selected[*cursor_idx] = !selected[*cursor_idx];
                }
                KeyCode::Char('a') => {
                    let all_selected = selected.iter().all(|&s| s);
                    for s in selected.iter_mut() {
                        *s = !all_selected;
                    }
                }
                KeyCode::Enter => return Ok(true),
                KeyCode::Char('q') | KeyCode::Esc => return Ok(false),
                _ => {}
            }
        }
    }
}
