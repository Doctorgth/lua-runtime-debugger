#pragma once

#include <windows.h>

void Ipc_SetRuntime(HMODULE self, HANDLE stopEvent);
void Ipc_Stop();
DWORD WINAPI Ipc_Thread(LPVOID);
