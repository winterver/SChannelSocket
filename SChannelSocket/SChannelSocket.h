#pragma once
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <winsock2.h>
#include <security.h>
#include <tchar.h>
#include <memory>

class SChannelSocket
{
    SChannelSocket();
    int Connect(SOCKET rawsocket, LPCTSTR hostname);

public:
    ~SChannelSocket();
    SChannelSocket(SChannelSocket&) = delete;
    SChannelSocket(SChannelSocket&&) = delete;

    friend std::unique_ptr<SChannelSocket> std::make_unique<SChannelSocket>();
    static std::unique_ptr<SChannelSocket> Create(SOCKET rawsocket, LPCTSTR hostname, int* error = nullptr);

    void Disconnect();

    // returns 0 on success, negative on error. all data are sent on success
    int Send(const void* buffer, int size);

    // blocks & reads up to size bytes, returns amount of bytes received on success (<= size)
    // returns 0 on disconnect or negative value on error
    int Receive(void* buffer, int size);

private:
    SOCKET m_Socket = INVALID_SOCKET;
    CredHandle m_Handle = { };
    CtxtHandle m_Context = { };
    SecPkgContext_StreamSizes m_Sizes = { };

    char m_Incoming[16384 + 512] = { };
    int m_Received = 0;       // byte count in incoming buffer
    int m_Used = 0;           // byte count of decrypted ciphertext
    int m_Available = 0;      // byte count of available plaintext
    char* m_Decrypted = 0;    // points to incoming buffer where data is decrypted inplace
};

