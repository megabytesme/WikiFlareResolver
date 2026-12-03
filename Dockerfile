# Stage 1: Build the application
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG TARGETARCH
WORKDIR /src

# Copy csproj and restore as distinct layers to leverage Docker layer caching
COPY *.csproj .
RUN dotnet restore

# Copy everything else and build
COPY . .
RUN if [ -n "$TARGETARCH" ]; then \
        dotnet publish -c Release -a "$TARGETARCH" -o /app/publish; \
    else \
        dotnet publish -c Release -o /app/publish; \
    fi

# Stage 2: Create the final runtime image
FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app/publish .

EXPOSE 8080
USER 1654:1654
ENTRYPOINT ["dotnet", "WikiFlareResolver.dll"]
