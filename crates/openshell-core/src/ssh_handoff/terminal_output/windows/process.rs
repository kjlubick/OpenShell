// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::ptr;

use tokio::task::JoinHandle;
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::HPCON;
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

pub(super) struct Process {
    handle: OwnedHandle,
    waiter: Option<JoinHandle<io::Result<ExitStatus>>>,
    status: Option<ExitStatus>,
}

impl Process {
    #[allow(unsafe_code)]
    pub(super) fn spawn(
        command: &Command,
        console: HPCON,
        stdin: Option<BorrowedHandle<'_>>,
        stderr: Option<BorrowedHandle<'_>>,
    ) -> io::Result<Self> {
        let environment = command_environment(command)?;
        let executable = find_executable(command.get_program(), &environment)?;
        let executable = wide_z(executable.as_os_str())?;
        let arguments = std::iter::once(command.get_program()).chain(command.get_args());
        let mut line = command_line(arguments)?;
        let environment = environment_block(&environment)?;
        let directory = command
            .get_current_dir()
            .map(|path| wide_z(path.as_os_str()))
            .transpose()?;

        let stdin = stdin.map(inheritable_handle).transpose()?;
        let stderr = stderr.map(inheritable_handle).transpose()?;
        let handles: Vec<_> = stdin
            .iter()
            .chain(&stderr)
            .map(OwnedHandle::as_raw_handle)
            .collect();
        let mut attributes = ProcessAttributes::new(if handles.is_empty() { 1 } else { 2 })?;
        attributes.set(
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            console as *const c_void,
            size_of::<HPCON>(),
        )?;
        if !handles.is_empty() {
            attributes.set(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr().cast(),
                size_of_val(handles.as_slice()),
            )?;
        }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb =
            u32::try_from(size_of::<STARTUPINFOEXW>()).expect("STARTUPINFOEXW fits a DWORD");
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        // Null standard handles are filled from the pseudoconsole. Explicitly
        // pass redirected handles so their bytes bypass the console host.
        startup.StartupInfo.hStdInput = stdin
            .as_ref()
            .map_or(ptr::null_mut(), AsRawHandle::as_raw_handle);
        startup.StartupInfo.hStdError = stderr
            .as_ref()
            .map_or(ptr::null_mut(), AsRawHandle::as_raw_handle);
        startup.lpAttributeList = attributes.raw;
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: the argument buffer is mutable, all passed strings and the
        // environment are terminated, and the attribute values, handles, and
        // startup data live through the syscall. No shell parses the arguments.
        if unsafe {
            CreateProcessW(
                executable.as_ptr(),
                line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                i32::from(!handles.is_empty()),
                CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                environment.as_ptr().cast(),
                directory.as_ref().map_or(ptr::null(), Vec::as_ptr),
                &raw const startup.StartupInfo,
                &raw mut info,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateProcessW returned owned process and thread handles.
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
        drop(unsafe { OwnedHandle::from_raw_handle(info.hThread) });
        Ok(Self {
            handle: process,
            waiter: None,
            status: None,
        })
    }

    pub(super) async fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.status {
            return Ok(status);
        }
        if self.waiter.is_none() {
            let handle = self.handle.try_clone()?;
            self.waiter = Some(tokio::task::spawn_blocking(move || wait(handle)));
        }
        let result = self.waiter.as_mut().expect("waiter initialized").await;
        self.waiter = None;
        let status = result.map_err(io::Error::other)??;
        self.status = Some(status);
        Ok(status)
    }

    pub(super) async fn kill(&mut self) -> io::Result<()> {
        terminate(&self.handle)?;
        self.wait().await?;
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = terminate(&self.handle);
        }
    }
}

#[allow(unsafe_code)]
fn wait(handle: OwnedHandle) -> io::Result<ExitStatus> {
    let mut status = 0;
    // SAFETY: the owned handle names a process and status is writable.
    if unsafe { WaitForSingleObject(handle.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0
        || unsafe { GetExitCodeProcess(handle.as_raw_handle(), &raw mut status) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(ExitStatus::from_raw(status))
}

#[allow(unsafe_code)]
fn terminate(handle: &OwnedHandle) -> io::Result<()> {
    // SAFETY: the owned handle names the process we just spawned.
    let handle = handle.as_raw_handle();
    match unsafe { WaitForSingleObject(handle, 0) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT if unsafe { TerminateProcess(handle, 1) } != 0 => Ok(()),
        _ => {
            let error = io::Error::last_os_error();
            // The child may have exited between WaitForSingleObject and kill.
            if unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0 {
                Ok(())
            } else {
                Err(error)
            }
        }
    }
}

#[allow(unsafe_code)]
fn inheritable_handle(handle: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut duplicate = ptr::null_mut();
    // SAFETY: the borrowed source is live and duplicate is a writable out pointer.
    let process = unsafe { GetCurrentProcess() };
    if unsafe {
        DuplicateHandle(
            process,
            handle.as_raw_handle(),
            process,
            &raw mut duplicate,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: DuplicateHandle returned a new handle owned by this process.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

struct ProcessAttributes {
    // The initialization API requires suitably aligned storage.
    _storage: Vec<usize>,
    raw: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcessAttributes {
    #[allow(unsafe_code)]
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: a null list queries the necessary allocation size.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &raw mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0; size.div_ceil(size_of::<usize>())];
        let raw = storage.as_mut_ptr().cast();
        // SAFETY: raw is suitably aligned and has at least size writable bytes.
        if unsafe { InitializeProcThreadAttributeList(raw, count, 0, &raw mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _storage: storage,
            raw,
        })
    }

    #[allow(unsafe_code)]
    fn set(&mut self, attribute: u32, value: *const c_void, len: usize) -> io::Result<()> {
        // SAFETY: the attribute list is initialized and its caller keeps the
        // attribute values and their handles alive until CreateProcessW returns.
        if unsafe {
            UpdateProcThreadAttribute(
                self.raw,
                0,
                attribute as usize,
                value,
                len,
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ProcessAttributes {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the list is still initialized in _storage.
        unsafe { DeleteProcThreadAttributeList(self.raw) };
    }
}

fn wide_z(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<_> = value.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains NUL",
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn command_line<'a>(args: impl Iterator<Item = &'a OsStr>) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    let mut line = Vec::new();
    for part in args {
        if !line.is_empty() {
            line.push(u16::from(b' '));
        }
        line.push(QUOTE);
        let mut slashes = 0;
        for unit in part.encode_wide() {
            match unit {
                0 => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "argument contains NUL",
                    ));
                }
                SLASH => slashes += 1,
                _ => {
                    // The Windows CRT treats backslashes specially only before
                    // a quote. Escape those backslashes and the literal quote.
                    let count = if unit == QUOTE {
                        2 * slashes + 1
                    } else {
                        slashes
                    };
                    line.extend(std::iter::repeat_n(SLASH, count));
                    slashes = 0;
                    line.push(unit);
                }
            }
        }
        line.extend(std::iter::repeat_n(SLASH, 2 * slashes));
        line.push(QUOTE);
    }
    line.push(0);
    Ok(line)
}

fn command_environment(command: &Command) -> io::Result<Vec<(OsString, OsString)>> {
    // The SSH entry points inherit the parent environment and apply per-command overrides.
    let mut vars: Vec<_> = env::vars_os().collect();
    for (key, value) in command.get_envs() {
        if key.is_empty() || key.encode_wide().any(|unit| matches!(unit, 0 | 61)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid environment name",
            ));
        }
        vars.retain(|(existing, _)| !existing.eq_ignore_ascii_case(key));
        if let Some(value) = value {
            vars.push((key.to_owned(), value.to_owned()));
        }
    }
    vars.sort_by_cached_key(|(key, _)| key.to_ascii_uppercase());
    Ok(vars)
}

fn environment_block(vars: &[(OsString, OsString)]) -> io::Result<Vec<u16>> {
    let mut block = Vec::new();
    for (key, value) in vars {
        block.extend(key.encode_wide());
        block.push(u16::from(b'='));
        block.extend(wide_z(value)?);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn find_executable(program: &OsStr, environment: &[(OsString, OsString)]) -> io::Result<PathBuf> {
    let mut path = PathBuf::from(program);
    if path.extension().is_none() {
        path.set_extension("exe");
    }
    if Path::new(program).components().count() != 1 {
        return Ok(path);
    }
    // Search the same trusted directories as std::process::Command. Do not
    // let CreateProcessW search the working directory for bare ssh.
    let application = env::current_exe()?;
    let path_var = environment
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .map(|(_, value)| value);
    application
        .parent()
        .map(Path::to_path_buf)
        .into_iter()
        .chain(system_directory(GetSystemDirectoryW))
        .chain(system_directory(GetWindowsDirectoryW))
        .chain(
            path_var
                .into_iter()
                .flat_map(env::split_paths)
                .filter(|path| !path.as_os_str().is_empty()),
        )
        .map(|directory| directory.join(&path))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SSH executable was not found"))
}

#[allow(unsafe_code)]
fn system_directory(read: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Option<PathBuf> {
    const CAPACITY: u32 = 260;
    let mut buffer = [0; CAPACITY as usize];
    // SAFETY: buffer holds the number of writable wide characters specified.
    let count = unsafe { read(buffer.as_mut_ptr(), CAPACITY) } as usize;
    (count != 0 && count < buffer.len())
        .then(|| PathBuf::from(OsString::from_wide(&buffer[..count])))
}
