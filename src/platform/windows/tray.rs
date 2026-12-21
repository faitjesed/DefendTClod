use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{cell::Cell, mem, ptr};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::{
        CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, FillRect, SelectObject, SetBkMode,
        SetTextColor, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, TRANSPARENT,
    },
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODS_SELECTED, ODT_MENU},
        HiDpi::GetDpiForWindow,
        Shell::{
            DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass, Shell_NotifyIconW, NIF_ICON,
            NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        },
        WindowsAndMessaging::*,
    },
};

const CALLBACK: u32 = WM_APP + 21;
const OPEN: usize = 1;
const EXIT: usize = 2;
const DIVIDER: usize = 3;
const SUBCLASS: usize = 1;
const CLASS: &str = "DefendTClod.TrayWindow";
const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | (g << 8) | (b << 16)
}
const SURFACE: u32 = rgb(29, 35, 38);
const HOVER: u32 = rgb(35, 65, 58);
const BORDER: u32 = rgb(48, 56, 59);
const TEAL: u32 = rgb(88, 215, 190);
const TEXT: u32 = rgb(243, 244, 242);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrayStatus {
    Off,
    Checking,
    Allowed,
    Blocked,
    Error,
}
impl TrayStatus {
    fn tooltip(self) -> &'static str {
        match self {
            Self::Off => "DefendTClod — Protection off",
            Self::Checking => "DefendTClod — Checking connection",
            Self::Allowed => "DefendTClod — Protected",
            Self::Blocked => "DefendTClod — Applications blocked",
            Self::Error => "DefendTClod — Protection error",
        }
    }
    fn color(self) -> [u8; 3] {
        match self {
            Self::Off => [150, 160, 170],
            Self::Checking => [255, 190, 75],
            Self::Allowed => [65, 217, 153],
            Self::Blocked | Self::Error => [250, 96, 110],
        }
    }
}

fn status_icon(status: TrayStatus) -> HICON {
    const SIZE: usize = 32;
    let [red, green, blue] = status.color();
    let mut and_mask = [255u8; SIZE * SIZE / 8];
    let mut pixels = [0u8; SIZE * SIZE * 4];
    for y in 0..SIZE {
        let half_width = if y < 19 { 12 } else { (30 - y as i32).max(0) };
        for x in 0..SIZE {
            let distance = (x as i32 - 15).abs();
            if y < 3 || y > 29 || distance > half_width {
                continue;
            }
            let position = (y * SIZE + x) * 4;
            pixels[position..position + 4].copy_from_slice(&[blue, green, red, 255]);
            and_mask[y * (SIZE / 8) + x / 8] &= !(0x80 >> (x % 8));
        }
    }
    unsafe {
        CreateIcon(
            GetModuleHandleW(ptr::null()),
            SIZE as i32,
            SIZE as i32,
            1,
            32,
            and_mask.as_ptr(),
            pixels.as_ptr(),
        )
    }
}
struct State {
    main: HWND,
    window: HWND,
    icon: Cell<HICON>,
    owned_icon: Cell<bool>,
    status: Cell<TrayStatus>,
    taskbar_created: u32,
    exiting: Cell<bool>,
    exit_requested: Cell<bool>,
    registered: Cell<bool>,
    dpi: Cell<u32>,
}

impl State {
    unsafe fn data(&self) -> NOTIFYICONDATAW {
        let mut data: NOTIFYICONDATAW = mem::zeroed();
        data.cbSize = mem::size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = self.window;
        data.uID = 1;
        data.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        data.uCallbackMessage = CALLBACK;
        data.hIcon = self.icon.get();
        for (target, value) in data.szTip.iter_mut().zip(wide(self.status.get().tooltip())) {
            *target = value;
        }
        data
    }

    unsafe fn add_icon(&self) -> bool {
        let added = Shell_NotifyIconW(NIM_ADD, &self.data()) != 0;
        self.registered.set(added);
        added
    }

    unsafe fn show(&self) {
        ShowWindow(
            self.main,
            if IsIconic(self.main) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            },
        );
        SetForegroundWindow(self.main);
    }

    unsafe fn action(&self, action: usize) {
        match action {
            OPEN => self.show(),
            EXIT => {
                self.exit_requested.set(true);
                self.show();
            }
            _ => {}
        }
    }

    unsafe fn menu(&self) {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        self.dpi.set(GetDpiForWindow(self.main).max(96));
        let background = CreateSolidBrush(SURFACE);
        let mut info: MENUINFO = mem::zeroed();
        info.cbSize = mem::size_of::<MENUINFO>() as u32;
        info.fMask = MIM_BACKGROUND;
        info.hbrBack = background;
        SetMenuInfo(menu, &info);
        AppendMenuW(menu, MF_OWNERDRAW, OPEN, ptr::null());
        AppendMenuW(menu, MF_OWNERDRAW | MF_DISABLED, DIVIDER, ptr::null());
        AppendMenuW(menu, MF_OWNERDRAW, EXIT, ptr::null());
        let mut point: POINT = mem::zeroed();
        if GetCursorPos(&mut point) != 0 {
            SetForegroundWindow(self.window);
            let selected = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                point.x,
                point.y,
                0,
                self.window,
                ptr::null(),
            );
            PostMessageW(self.window, WM_NULL, 0, 0);
            self.action(selected as usize);
        }
        DestroyMenu(menu);
        DeleteObject(background);
    }

    fn scale(&self, value: i32) -> i32 {
        (value * self.dpi.get() as i32 + 48) / 96
    }

    unsafe fn measure(&self, item: &mut MEASUREITEMSTRUCT) {
        item.itemWidth = self.scale(190) as u32;
        item.itemHeight = self.scale(if item.itemID as usize == DIVIDER {
            9
        } else {
            38
        }) as u32;
    }

    unsafe fn draw(&self, item: &DRAWITEMSTRUCT) {
        let rect = item.rcItem;
        let selected = item.itemState & ODS_SELECTED != 0 && item.itemID as usize != DIVIDER;
        let brush = CreateSolidBrush(if selected { HOVER } else { SURFACE });
        FillRect(item.hDC, &rect, brush);
        DeleteObject(brush);
        if item.itemID as usize == DIVIDER {
            let y = (rect.top + rect.bottom) / 2;
            let divider = RECT {
                left: rect.left + self.scale(12),
                top: y,
                right: rect.right - self.scale(12),
                bottom: y + 1,
            };
            let brush = CreateSolidBrush(BORDER);
            FillRect(item.hDC, &divider, brush);
            DeleteObject(brush);
            return;
        }
        if selected {
            let accent = RECT {
                left: rect.left,
                top: rect.top + self.scale(7),
                right: rect.left + self.scale(3),
                bottom: rect.bottom - self.scale(7),
            };
            let brush = CreateSolidBrush(TEAL);
            FillRect(item.hDC, &accent, brush);
            DeleteObject(brush);
        }
        let text = wide(if item.itemID as usize == OPEN {
            "Open DefendTClod"
        } else {
            "Exit"
        });
        let font = CreateFontW(
            -self.scale(14),
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide("Segoe UI").as_ptr(),
        );
        let old_font = if font.is_null() {
            ptr::null_mut()
        } else {
            SelectObject(item.hDC, font)
        };
        let old_mode = SetBkMode(item.hDC, TRANSPARENT as i32);
        let old_color = SetTextColor(item.hDC, if selected { TEAL } else { TEXT });
        let mut text_rect = RECT {
            left: rect.left + self.scale(15),
            right: rect.right - self.scale(10),
            ..rect
        };
        DrawTextW(
            item.hDC,
            text.as_ptr(),
            -1,
            &mut text_rect,
            DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX,
        );
        SetTextColor(item.hDC, old_color);
        SetBkMode(item.hDC, old_mode);
        if !font.is_null() {
            SelectObject(item.hDC, old_font);
            DeleteObject(font);
        }
    }
}

pub struct Tray {
    state: Box<State>,
}

impl Tray {
    pub fn set_status(&self, status: Option<&crate::core::protection::Status>) {
        use crate::core::protection::Status;
        let status = match status {
            Some(Status::Allowed) => TrayStatus::Allowed,
            Some(Status::Blocked) => TrayStatus::Blocked,
            Some(Status::Error(_)) => TrayStatus::Error,
            Some(Status::Checking) => TrayStatus::Checking,
            _ => TrayStatus::Off,
        };
        if self.state.status.get() == status {
            return;
        }
        let icon = status_icon(status);
        if icon.is_null() {
            return;
        }
        let old_icon = self.state.icon.replace(icon);
        let old_owned = self.state.owned_icon.replace(true);
        let old_status = self.state.status.replace(status);
        unsafe {
            if Shell_NotifyIconW(NIM_MODIFY, &self.state.data()) == 0 {
                self.state.icon.set(old_icon);
                self.state.owned_icon.set(old_owned);
                self.state.status.set(old_status);
                DestroyIcon(icon);
            } else if old_owned {
                DestroyIcon(old_icon);
            }
        }
    }
    pub fn take_exit_request(&self) -> bool {
        self.state.exit_requested.replace(false)
    }

    pub fn finish_exit(&self) {
        self.state.exiting.set(true);
        unsafe {
            PostMessageW(self.state.main, WM_CLOSE, 0, 0);
        }
    }

    pub fn new(window: &impl HasWindowHandle) -> Result<Self, String> {
        let handle = window
            .window_handle()
            .map_err(|error| error.to_string())?
            .as_raw();
        let RawWindowHandle::Win32(handle) = handle else {
            return Err("Windows window handle unavailable".into());
        };
        let main = handle.hwnd.get() as HWND;
        unsafe {
            let instance = GetModuleHandleW(ptr::null());
            let class_name = wide(CLASS);
            let mut class: WNDCLASSW = mem::zeroed();
            class.hInstance = instance;
            class.lpszClassName = class_name.as_ptr();
            class.lpfnWndProc = Some(tray_proc);
            if RegisterClassW(&class) == 0 {
                return Err("Could not register tray window".into());
            }
            let hidden = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class_name.as_ptr(),
                wide("DefendTClod Tray").as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                instance,
                ptr::null(),
            );
            if hidden.is_null() {
                UnregisterClassW(class_name.as_ptr(), instance);
                return Err("Could not create tray window".into());
            }
            let mut icon = status_icon(TrayStatus::Off);
            let owned_icon = !icon.is_null();
            if icon.is_null() {
                icon = LoadIconW(ptr::null_mut(), IDI_APPLICATION);
            }
            let mut tray = Self {
                state: Box::new(State {
                    main,
                    window: hidden,
                    icon: Cell::new(icon),
                    owned_icon: Cell::new(owned_icon),
                    status: Cell::new(TrayStatus::Off),
                    taskbar_created: RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
                    exiting: Cell::new(false),
                    exit_requested: Cell::new(false),
                    registered: Cell::new(false),
                    dpi: Cell::new(96),
                }),
            };
            let state = (&mut *tray.state) as *mut State as usize;
            SetWindowLongPtrW(hidden, GWLP_USERDATA, state as isize);
            if !tray.state.add_icon() {
                return Err("Could not create tray icon".into());
            }
            if SetWindowSubclass(main, Some(main_proc), SUBCLASS, state) == 0 {
                return Err("Could not install tray window handler".into());
            }
            Ok(tray)
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            RemoveWindowSubclass(self.state.main, Some(main_proc), SUBCLASS);
            if self.state.registered.get() {
                Shell_NotifyIconW(NIM_DELETE, &self.state.data());
            }
            if self.state.owned_icon.get() {
                DestroyIcon(self.state.icon.get());
            }
            SetWindowLongPtrW(self.state.window, GWLP_USERDATA, 0);
            DestroyWindow(self.state.window);
            UnregisterClassW(wide(CLASS).as_ptr(), GetModuleHandleW(ptr::null()));
        }
    }
}

unsafe extern "system" fn tray_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let pointer = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const State;
    if let Some(state) = pointer.as_ref() {
        if message == WM_MEASUREITEM {
            if let Some(item) = (lparam as *mut MEASUREITEMSTRUCT).as_mut() {
                if item.CtlType == ODT_MENU {
                    state.measure(item);
                    return 1;
                }
            }
        }
        if message == WM_DRAWITEM {
            if let Some(item) = (lparam as *const DRAWITEMSTRUCT).as_ref() {
                if item.CtlType == ODT_MENU {
                    state.draw(item);
                    return 1;
                }
            }
        }
        if message == CALLBACK {
            match lparam as u32 {
                WM_LBUTTONDBLCLK => state.show(),
                WM_RBUTTONUP => state.menu(),
                _ => {}
            }
            return 0;
        }
        if message == WM_COMMAND {
            state.action(wparam & 0xffff);
            return 0;
        }
        if message == state.taskbar_created && message != 0 {
            if !state.add_icon() {
                state.show();
            }
            return 0;
        }
    }
    DefWindowProcW(hwnd, message, wparam, lparam)
}

unsafe extern "system" fn main_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _: usize,
    data: usize,
) -> LRESULT {
    let state = &*(data as *const State);
    if message == WM_ENDSESSION && wparam != 0 {
        state.exiting.set(true);
    }
    if !state.exiting.get() && state.registered.get() {
        if message == WM_CLOSE
            || (message == WM_SYSCOMMAND && (wparam & 0xfff0) == SC_MINIMIZE as usize)
        {
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        }
    }
    if message == WM_NCDESTROY {
        RemoveWindowSubclass(hwnd, Some(main_proc), SUBCLASS);
    }
    DefSubclassProc(hwnd, message, wparam, lparam)
}

#[cfg(test)]
mod status_tests {
    use super::*;
    #[test]
    fn creates_each_status_icon() {
        for status in [
            TrayStatus::Off,
            TrayStatus::Checking,
            TrayStatus::Allowed,
            TrayStatus::Blocked,
            TrayStatus::Error,
        ] {
            let icon = status_icon(status);
            assert!(!icon.is_null());
            assert_ne!(unsafe { DestroyIcon(icon) }, 0);
        }
    }
}
