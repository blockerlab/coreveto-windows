/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_UI_WIN32_H
#define COREVETO_UI_WIN32_H

#include <windows.h>

/* Launches the native Win32 6-tab Control Panel + System Tray icon (XP SP3 – Win 8.1+). */
int cv_ui_run(HINSTANCE hInst, int nCmdShow);

#endif /* COREVETO_UI_WIN32_H */
