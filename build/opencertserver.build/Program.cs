namespace OpenCertServer.Build;

using System;
using Cake.Frosting;

public static class Program
{
    public static int Main(string[] args)
    {
        return new CakeHost()
            .InstallTool(new Uri("dotnet:?package=GitVersion.Tool&version=6.3.0"))
            .UseContext<BuildContext>()
            .Run(args);
    }
}
