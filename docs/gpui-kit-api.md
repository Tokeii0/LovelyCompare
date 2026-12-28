# GPUI Kit 1.1 (`gpui-kit = "1.1.0"`) Verified API Reference

> Verified directly against local Cargo registry sources:
> - `gpui-kit` `1.1.0` (`edition = "2024"`)
> - `gpui` `0.3.0` (default `gpui-pre` backend) / `gpui-fast` `0.1.25` (optional `gpui-fast` backend)
> - `gpui-base` `1.1.0`
> - `gpui-component` `1.1.0`
> - `gpui-kit-assets` `1.1.0`

---

## 1. Crate Wiring & Backend Features

Applications depend **only** on `gpui-kit` (never directly on `gpui`, `gpui-component`, or `gpui-base`).

In workspace `Cargo.toml`:
```toml
gpui-kit = { version = "1.1", default-features = false, features = ["component", "assets", "x11", "web-threads"] }
```

In `crates/lc-app/Cargo.toml`:
```toml
[features]
default = ["gpui-pre"]
gpui-pre = ["gpui-kit/gpui-pre"]
gpui-fast = ["gpui-kit/gpui-fast"]
```

- Default build (`cargo build`) selects official GPUI (`gpui-pre`, `gpui = 0.3.0`).
- Optional GPUI Fast build (`cargo build -p lc-app --no-default-features --features gpui-fast` or `--features gpui-fast`) selects `gpui-fast = 0.1.25` with **zero import changes**.

---

## 2. Re-exports & Recommended Imports

| Module Path | Backing Crate | Contents |
| --- | --- | --- |
| `gpui_kit::*` | `gpui` / `gpui_fast` | Core GPUI types (`App`, `Window`, `Context`, `Entity`, `Render`, `IntoElement`, `div`, `px`, `rgba`, `Hsla`, `canvas`, `PathBuilder`, `KeyBinding`, `WindowOptions`, `Bounds`, etc.) + facade-aware macros (`actions!`, `#[derive(IntoElement)]`, `#[derive(Action)]`, `#[gpui_kit::test]`) |
| `gpui_kit::prelude::*` | `gpui::prelude` | `FluentBuilder`, `InteractiveElement`, `ParentElement`, `Styled`, `IntoElement`, `Render`, `VisualContext` |
| `gpui_kit::platform` | `gpui_platform` / `gpui_fast_platform` | `application()` entry point |
| `gpui_kit::base` | `gpui-base` | Unstyled behavior primitives (`Root`, `DockArea`, `DockLayout`, `TreeState`, `InputState`, `EditorState`, `TextareaState`, `PopoverState`, `ResizableState`, `VirtualList`, `motion`, etc.) |
| `gpui_kit::component` | `gpui-component` | Styled UI kit (`ActiveTheme`, `Sizable`, `Size`, `StyledExt`, `TitleBar`, `WindowExt`, `h_flex`, `v_flex`, `button`, `tab`, `dock`, `table`, `tree`, `input`, `dialog`, `popover`, `resizable`, `command`, `diff`, `theme`, `menu`, `scroll`, `badge`, `tag`, `tooltip`, `separator`, `checkbox`, `switch`, `select`, `slider`, `progress`, `sidebar`, `status_bar`, `notification`, `Icon`, `IconName`) |
| `gpui_kit::assets` | `gpui-kit-assets` | `Assets` (default component icons), `AllAssets` (complete Lucide SVG catalog), `IconName` (full catalog), `IconNamed`, `icon_assets!` |

> **Important**: Always use `gpui_kit::actions!(namespace, [A, B])` instead of `gpui::actions!`, and import `use gpui_kit::*;` so derive macros resolve cleanly on both `gpui-pre` and `gpui-fast`.

---

## 3. Application Bootstrap, `Root`, `TitleBar`, and Windows

```rust
use gpui_kit::component::{TitleBar, ActiveTheme as _, h_flex, v_flex};
use gpui_kit::*;

fn main() {
    // Use `AllAssets` for the complete Lucide icon catalog (or `Assets` for default subset).
    // Without `.with_assets(...)`, component icons render blank!
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(|cx| {
            // Initializes gpui-component + gpui-base (Theme, Dialog, Popover, Dock, Input, Table, Tree, Command, etc.)
            gpui_kit::init(cx);

            let bounds = Bounds::centered(None, size(px(1360.), px(860.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(960.), px(600.))),
                ..TitleBar::window_options()
            };

            // `gpui_kit::open_window` automatically wraps your view in `gpui_kit::base::Root`.
            // Do NOT wrap in `Root::new` a second time.
            // CRITICAL: Always call `.detach()` or `.detach_and_log_err(cx)` — dropping the returned Task cancels window opening!
            gpui_kit::open_window(options, cx, |window, cx| {
                cx.new(|cx| MyAppView::new(window, cx))
            })
            .detach_and_log_err(cx);
        });
}
```

- `TitleBar::window_options()` configures transparent/custom titlebar and `app_owns_titlebar_drag: true`.
- `TitleBar::new().child(...)` automatically draws Windows/Linux minimize/maximize/close window controls (height `TITLE_BAR_HEIGHT = px(34.)`). Turn them off via `.window_controls(false)` only if drawing your own.

---

## 4. `Theme` & Custom Palette Switching

Module: `gpui_kit::component::theme::{Theme, ThemeColor, ThemeMode, ActiveTheme}`

Read active theme inside `render`:
```rust
use gpui_kit::component::ActiveTheme as _;
let border = cx.theme().border;
let fg = cx.theme().foreground;
let muted_fg = cx.theme().muted_foreground;
```

Update theme colors (e.g., applying `lc_core::ThemePalette`):
```rust
use gpui_kit::component::theme::{Theme, ThemeMode};

// Step 1: Switch light/dark mode FIRST (loads that mode's base defaults).
Theme::change(if palette.is_dark { ThemeMode::Dark } else { ThemeMode::Light }, None, cx);

// Step 2: Apply custom palette overrides in `Theme::update` (reconciles ThemeTokens, syncs Base theme, refreshes all windows).
// NEVER mutate `theme.mode` and `theme.colors` inside the same `Theme::update` closure — mode change reloads defaults over color edits!
Theme::update(cx, |theme| {
    theme.colors.background = rgba(palette.window_bg.to_u32_rgba()).into();
    theme.colors.foreground = rgba(palette.text_primary.to_u32_rgba()).into();
    theme.colors.primary = rgba(palette.accent.to_u32_rgba()).into();
    theme.colors.border = rgba(palette.border.to_u32_rgba()).into();
    theme.colors.title_bar = rgba(palette.title_bar_bg.to_u32_rgba()).into();
    theme.colors.sidebar = rgba(palette.sidebar_bg.to_u32_rgba()).into();
    theme.colors.status_bar = rgba(palette.status_bar_bg.to_u32_rgba()).into();
    theme.colors.selection = rgba(palette.selection_bg.to_u32_rgba()).into();
    theme.colors.ring = rgba(palette.focus_ring.to_u32_rgba()).into();
    theme.radius = px(6.);
});
```

Key `ThemeColor` fields (all `Hsla`):
`background`, `foreground`, `muted`, `muted_foreground`, `border`, `accent`, `accent_foreground`, `primary`, `primary_hover`, `primary_active`, `primary_foreground`, `secondary`, `secondary_foreground`, `title_bar`, `title_bar_border`, `sidebar`, `sidebar_border`, `sidebar_foreground`, `status_bar`, `status_bar_border`, `tab_bar`, `tab`, `tab_active`, `tab_foreground`, `tab_active_foreground`, `table`, `table_head`, `table_hover`, `table_active`, `table_even`, `table_row_border`, `list`, `list_hover`, `list_active`, `popover`, `popover_foreground`, `input`, `ring`, `selection`, `caret`, `info`, `success`, `warning`, `danger`, `overlay`, `scrollbar`, `scrollbar_thumb`, `scrollbar_thumb_hover`.

---

## 5. `TabBar` & Drag Reorder

Module: `gpui_kit::component::tab::{TabBar, Tab, TabVariant}`

```rust
use gpui_kit::component::tab::{TabBar, Tab};

TabBar::new("session-tabs")
    .underline() // or .pill(), .outline(), .segmented(), .folder()
    .selected_index(self.active_tab)
    .menu(true) // overflow menu button
    .max_width(px(220.))
    .children(self.tabs.iter().map(|t| {
        Tab::new().label(t.title.clone()) // or .prefix(icon), .suffix(close_btn)
    }))
    .on_click(cx.listener(|this, ix: &usize, _, cx| {
        this.active_tab = *ix;
        cx.notify();
    }))
    // Built-in browser-style drag reorder (enabled simply by attaching `.on_reorder`):
    .on_reorder(cx.listener(|this, from: usize, to: usize, _, cx| {
        let item = this.tabs.remove(from);
        this.tabs.insert(to, item);
        cx.notify();
    }))
    .context_menu(cx.listener(|this, ix, menu, window, cx| {
        menu // add Close / Close Others via PopupMenu
    }))
```

---

## 6. `DockArea` & `DockSkin` (1.1 Architecture)

Module: `gpui_kit::component::dock::{DockArea, DockLayout, DockPlacement, DockSkin, DockToggleEvent, BasePanel, Panel, PanelHandle}`

> **1.1 Breaking Change**: `gpui-base` owns dock behavior (`DockArea`, `DockLayout`, `BasePanel`), while `gpui-component` owns appearance via `DockSkin` and `Panel`. There is no `DockItem`; layouts are built with `DockLayout`.

1. Implement both `BasePanel` (behavior) and `Panel` (presentation) on your panel views:
   - `BasePanel`: `panel_name(&self, cx) -> &'static str`, `closable(&self, cx) -> bool`, `zoomable(&self, cx) -> Option<PanelControl>` etc.
   - `Panel`: `title(&mut self, window, cx) -> impl IntoElement`, `tab_name(&self, cx)`, `toolbar_buttons(...)`, `dropdown_menu(...)`.
2. Wrap panel entities in `Arc::new(PanelHandle::new(panel_entity))` when adding to `DockLayout`:
   ```rust
   use std::sync::Arc;
   use gpui_kit::component::dock::{DockLayout, DockPlacement, DockSkin, PanelHandle};

   let (dock_area, dock_skin) = DockSkin::dock_area("main-dock", Some(1), window, cx);
   dock_area.update(cx, |area, cx| {
       let left_layout = DockLayout::tabs()
           .panel_view(Arc::new(PanelHandle::new(sessions_panel.clone())), cx)
           .panel_view(Arc::new(PanelHandle::new(ast_panel.clone())), cx);
       area.set_dock(DockPlacement::Left, left_layout, window, cx);

       let bottom_layout = DockLayout::tabs()
           .panel_view(Arc::new(PanelHandle::new(ai_panel.clone())), cx);
       area.set_dock(DockPlacement::Bottom, bottom_layout, window, cx);

       let center_layout = DockLayout::tabs()
           .panel_view(Arc::new(PanelHandle::new(workspace_panel.clone())), cx);
       area.set_center(center_layout, window, cx);
   });
   ```
3. Toggle docks programmatically: `area.toggle_dock(DockPlacement::Left, window, cx)` and `area.is_dock_open(DockPlacement::Left)`.
4. Render `dock_area.clone()` directly as a child element!

---

## 7. `DataTable` (Virtualized Grid) vs `Table` (Stateless)

Module: `gpui_kit::component::table::{DataTable, TableState, TableDelegate, Column, ColumnSort, TableEvent, TableSelection, Table, TableHeader, TableBody, TableRow, TableHead, TableCell}`

For large folder trees, CSV/Excel grids, and hex views, use **`DataTable` + `TableState<D>` + `TableDelegate`**:
```rust
use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableEvent, TableState};

struct MyDelegate { /* rows, cols */ }

impl TableDelegate for MyDelegate {
    fn columns_count(&self, _cx: &App) -> usize { 4 }
    fn rows_count(&self, _cx: &App) -> usize { self.rows.len() }
    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        Column::new(format!("col-{col_ix}"), "Name").width(px(180.)).sortable()
    }
    fn render_td(&mut self, row_ix: usize, col_ix: usize, window: &mut Window, cx: &mut Context<TableState<Self>>) -> impl IntoElement {
        div().child(self.cell_text(row_ix, col_ix))
    }
}

// Create once and store Entity<TableState<MyDelegate>> on your view:
let table_state = cx.new(|cx| {
    TableState::new(delegate, cx)
        .cell_selectable(true)
        .row_selectable(true)
});

// Subscribe to `TableEvent`: SelectRow, DoubleClickedRow, SelectCell, DoubleClickedCell, RightClickedRow, MoveColumn, ColumnWidthsChanged.
// Render:
DataTable::new(&self.table_state).stripe(true).bordered(true)
```

For small static tables (metadata, summary), use stateless `Table::new().small().child(TableHeader::new()...).child(TableBody::new()...)`.

---

## 8. `Tree`

Module: `gpui_kit::component::tree::{Tree, tree, TreeState, TreeItem, TreeEntry, TreeEvent}`

```rust
use gpui_kit::component::{list::ListItem, tree::{Tree, TreeItem, TreeState}};

let tree_state = cx.new(|cx| {
    TreeState::new(cx).items(vec![
        TreeItem::new("src", "src")
            .expanded(true)
            .child(TreeItem::new("src/main.rs", "main.rs")),
    ])
});

Tree::new(&self.tree_state, |ix, entry, selected, _window, _cx| {
    ListItem::new(ix)
        .pl(px(16. * entry.depth() as f32))
        .selected(selected)
        .child(entry.item().label.clone())
})
```

---

## 9. `Input`, `Textarea`, and `Editor`

Module: `gpui_kit::component::input::{Input, InputState, InputEvent, Textarea, TextareaState, Editor, EditorState}`

> **1.1 Separation**:
> - `Input` + `InputState`: single-line text field (paths, search boxes, filter inputs, inline table cell edit).
> - `Textarea` + `TextareaState`: multi-line plain text input.
> - `Editor` + `EditorState`: source-code editor with line numbers, gutter decorations, folding, indentation.

```rust
use gpui_kit::component::input::{Input, InputEvent, InputState};

// Create persistent entity in constructor (NEVER inside render!):
let input_state = cx.new(|cx| InputState::new(window, cx).placeholder("Enter path or URI..."));

// Subscribe to events: InputEvent::Change, InputEvent::PressEnter { secondary, shift }, InputEvent::Focus, InputEvent::Blur
cx.subscribe(&input_state, |this, state, event: &InputEvent, cx| {
    if matches!(event, InputEvent::Change) {
        let val: SharedString = state.read(cx).value();
        this.query = val.to_string();
        cx.notify();
    }
}).detach();

// Programmatically set value:
input_state.update(cx, |s, cx| s.set_value("E:/demo", window, cx));

// Render:
Input::new(&self.input_state).small().cleanable(true)
```

---

## 10. `Button`

Module: `gpui_kit::component::button::{Button, ButtonVariants, ButtonGroup, ButtonRounded, ButtonCustomVariant}` + `gpui_kit::component::Sizable`

```rust
use gpui_kit::component::{Sizable as _, button::{Button, ButtonVariants as _}};

Button::new("sync-run")
    .primary()      // variants: .primary(), .secondary(), .danger(), .warning(), .success(), .info(), .ghost(), .link(), .text(), .outline()
    .small()        // sizes via Sizable: .xsmall(), .small(), .medium(), .large()
    .icon(gpui_kit::assets::IconName::Play) // accepts any `IconNamed`
    .label("Execute Sync")
    .tooltip("Run sync after Dry-Run preview")
    .disabled(false)
    .on_click(cx.listener(|this, _ev, window, cx| { /* ... */ }))
```

---

## 11. `Dialog` / `AlertDialog` & `Sheet` (via `WindowExt`)

Module: `gpui_kit::component::{WindowExt, dialog::{Dialog, AlertDialog, DialogButtonProps}}`

```rust
use gpui_kit::component::WindowExt as _;

// Open a modal dialog (remember: builder is a render closure, create persistent entities BEFORE calling open_dialog):
window.open_dialog(cx, move |dialog, _window, _cx| {
    dialog
        .title("Sync Dry-Run Preview")
        .w(px(640.))
        .confirm() // adds Cancel + OK footer
        .on_ok(move |_, window, cx| {
            // return true to close dialog
            true
        })
        .child(div().child("12 files to update, 2 files to move to Recycle Bin"))
});

// Close programmatically:
window.close_dialog(cx);
```

---

## 12. `Popover`

Module: `gpui_kit::component::popover::{Popover, PopoverState}`

```rust
use gpui_kit::component::popover::Popover;

Popover::new("rules-popover")
    .anchor(Anchor::TopLeft)
    .trigger(Button::new("rules-btn").ghost().small().label("Rules"))
    .content(|_state, _window, _cx| {
        v_flex().gap_2().p_2().child("Ignore Whitespace")
    })
```

---

## 13. `Command` (Built-in Raycast-style Command Palette)

Module: `gpui_kit::component::command::{Command, CommandState, CommandGroup, CommandItem, CommandEntry}`

```rust
use gpui_kit::component::command::{Command, CommandGroup, CommandItem, CommandState};

// Create persistent state once:
let cmd_state = cx.new(|cx| CommandState::new(window, cx));

// Render inside a centered Dialog or floating overlay:
Command::new(&self.cmd_state)
    .placeholder("Type a command or search...")
    .highlight_matches(true)
    .group(
        CommandGroup::new()
            .label("Sessions")
            .item(CommandItem::new().label("New Text Compare").icon(gpui_kit::assets::IconName::FileDiff))
            .item(CommandItem::new().label("New Folder Compare").icon(gpui_kit::assets::IconName::FolderSync)),
    )
    .on_confirm(cx.listener(|this, ix, window, cx| { /* execute command */ }))
    .on_cancel(cx.listener(|this, window, cx| { /* close palette */ }))
```

---

## 14. `Resizable` Panels & Split Views

Module: `gpui_kit::component::resizable::{h_resizable, v_resizable, resizable_panel, ResizableState, ResizablePanelEvent}`

```rust
use gpui_kit::component::resizable::{h_resizable, resizable_panel};

h_resizable("text-diff-split")
    .child(resizable_panel().size(px(500.)).size_range(px(200.)..px(2000.)).child(left_pane))
    .child(resizable_panel().child(right_pane))
```

---

## 15. `canvas` & Custom Vector Painting (Bezier Diff Ribbons & Minimap)

From `gpui_kit::*`: `canvas`, `PathBuilder`, `Bounds`, `Pixels`, `Point`, `point`, `px`, `fill`, `PaintQuad`

```rust
use gpui_kit::*;

canvas(
    // 1. prepaint: compute geometry from `bounds: Bounds<Pixels>`
    move |bounds, _window, _cx| bounds,
    // 2. paint: issue draw commands on `window`
    move |bounds, _data, window, _cx| {
        let mut path = PathBuilder::fill();
        let x0 = bounds.left();
        let x1 = bounds.right();
        let mid_x = (x0 + x1) * 0.5;

        let p0 = point(x0, bounds.top() + px(20.));
        let p1 = point(x1, bounds.top() + px(48.));
        let p2 = point(x1, bounds.top() + px(96.));
        let p3 = point(x0, bounds.top() + px(56.));

        path.move_to(p0);
        // NOTE: Argument order is `(to, control_a, control_b)` — destination `to` is FIRST!
        path.cubic_bezier_to(p1, point(mid_x, p0.y), point(mid_x, p1.y));
        path.line_to(p2);
        path.cubic_bezier_to(p3, point(mid_x, p2.y), point(mid_x, p3.y));
        path.close();

        if let Ok(built) = path.build() {
            window.paint_path(built, ribbon_hsla);
        }

        // Solid rectangles (e.g. Global Diff Minimap ticks & viewport):
        window.paint_quad(fill(
            Bounds::new(point(bounds.left(), bounds.top()), size(px(12.), px(4.))),
            marker_hsla,
        ));
    },
)
.size_full()
```

---

## 16. Icons (`IconName` & `Icon`)

- `gpui_kit::component::IconName`: Small default subset embedded by `Assets` (marked `#[non_exhaustive]`).
- `gpui_kit::assets::IconName`: Complete Lucide catalog (requires `.with_assets(gpui_kit::assets::AllAssets)`).
- Both implement `IconNamed` and `RenderOnce`, so you can pass either directly to `.child(Icon::new(IconName::Search).size_4())` or `Button::new("id").icon(IconName::Folder)`.
- Always size icons consistently on the 4px grid (`px(16.)` / `.size_4()`).

---

## 17. Actions & Keybindings

```rust
use gpui_kit::*;

// Define unit actions (always via gpui_kit::actions!):
actions!(lovelycompare, [NextDiff, PrevDiff, SaveLeft, SaveRight, OpenCommandPalette]);

// Register global or context-scoped keybindings inside `app.run(|cx| ...)`:
cx.bind_keys([
    KeyBinding::new("ctrl-k", OpenCommandPalette, None),
    KeyBinding::new("alt-down", NextDiff, Some("TextCompare")),
    KeyBinding::new("alt-up", PrevDiff, Some("TextCompare")),
    KeyBinding::new("ctrl-s", SaveLeft, Some("TextCompare")),
]);

// Handle actions in a view (set `.key_context("TextCompare")` and `.track_focus(&self.focus_handle)`):
div()
    .key_context("TextCompare")
    .track_focus(&self.focus_handle)
    .on_action(cx.listener(|this, _: &NextDiff, window, cx| {
        this.jump_next_diff(window, cx);
    }))
```

---

## 18. Built-in Virtualized Diff Viewer Reference

`gpui_kit::component::diff` also ships a read-only virtualized patch display (`Diff`, `DiffState`, `DiffMode::Split | Unified`, `DiffFile`). For LovelyCompare's editable side-by-side text diff, Bezier connector ribbons, AST outline, move detection, and 3-way merge output, combine custom virtualized lists (`uniform_list` / `v_virtual_list`) + `Editor`/`Input` + `canvas` while reusing `gpui_kit::component` chrome (`TitleBar`, `TabBar`, `DockArea`, `Command`, `DataTable`, `Tree`, `Dialog`, `Popover`, `Resizable`, `Button`).
