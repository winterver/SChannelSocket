#include <iostream>
#include <tchar.h>
#include "SChannelSocket.h"

#define DESTINATION "www.baidu.com"
#define PORT "443"
#define PATH "/"

SOCKET ConnectByName(int af, int type, LPCTSTR name, LPCTSTR port)
{
    SOCKET rawsocket = socket(af, type, 0);
    if (rawsocket == INVALID_SOCKET)
        return INVALID_SOCKET;

    if (!WSAConnectByName(rawsocket, (LPTSTR)name, (LPTSTR)port,
        NULL, NULL, NULL, NULL, NULL, NULL))
    {
        closesocket(rawsocket);
        return INVALID_SOCKET;
    }

    return rawsocket;
}

int main()
{
    int ret;
    WSADATA wsadata;
    if (WSAStartup(MAKEWORD(2, 2), &wsadata) != 0)
        return 1;

    SOCKET rawsocket;

    if ((rawsocket = ConnectByName(AF_INET, SOCK_STREAM, _T("localhost"), _T("9910"))) != INVALID_SOCKET)
    {
        char request[] =
            "CONNECT " DESTINATION ":" PORT " HTTP/1.1" "\r\n"
            "Proxy-Connection: Keep-Alive"              "\r\n"
            "\r\n";

        char* sbuffer = request;
        int tosend = sizeof(request) - 1;

        while (tosend != 0)
        {
            if ((ret = send(rawsocket, sbuffer, tosend, 0)) < 0)
                return 2;

            sbuffer += ret;
            tosend -= ret;
        }

        char rbuffer[512];
        int received = 0;
        
        while (true)
        {
            if ((ret = recv(rawsocket, rbuffer + received, sizeof(rbuffer) - received, 0)) < 0)
                return 3;

            received += ret;

            if (received >= 4 && memcmp(rbuffer + received - 4, "\r\n\r\n", 4) == 0)
                break;

            if (received == sizeof(rbuffer))
                return 4;
        }

        printf("%.*s", received, rbuffer);
    }
    else if ((rawsocket = ConnectByName(AF_INET, SOCK_STREAM, _T(DESTINATION), _T(PORT))) == INVALID_SOCKET)
    {
        return 5;
    }

    std::unique_ptr<SChannelSocket> socket;
    if (!(socket = SChannelSocket::Create(rawsocket, _T(DESTINATION), &ret)))
        return ret;

    char request[] =
        "GET " PATH " HTTP/1.1" "\r\n"
        "Host: " DESTINATION    "\r\n"
        "Connection: close"     "\r\n"
        "\r\n";

    if ((ret = socket->Send(request, sizeof(request) - 1)) < 0)
    {
        printf("Error sending request\n");
        return ret;
    }

    for (;;)
    {
        char buffer[512];
        int r = socket->Receive(buffer, sizeof(buffer));

        if (r < 0)
        {
            printf("Error receiving data\n");
            break;
        }
        else if (r == 0)
        {
            // server disconnected
            break;
        }
        else
        {
            fwrite(buffer, 1, r, stdout);
            fflush(stdout);
        }
    }

    socket->Disconnect();
    shutdown(rawsocket, SD_BOTH);
    closesocket(rawsocket);
}