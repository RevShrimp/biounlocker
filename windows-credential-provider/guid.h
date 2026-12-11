#pragma once

#include <windows.h>
#include <initguid.h>

// {A7B4F291-5E8C-4D3A-9B12-7F6E3C8D4A10}
DEFINE_GUID(CLSID_BioUnlockCredentialProvider,
    0xa7b4f291, 0x5e8c, 0x4d3a, 0x9b, 0x12, 0x7f, 0x6e, 0x3c, 0x8d, 0x4a, 0x10);

#define BIOUNLOCK_PIPE_NAME L"\\\\.\\pipe\\BioUnlockPipe"
