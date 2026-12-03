# Stage 1: Build the application
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:8.0@sha256:ff39a765f04619c8d146796fc09b38499ae5984f4a2a4c3a0a57d0022855daee AS build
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
FROM mcr.microsoft.com/dotnet/aspnet:8.0@sha256:63a1e42746a20795273c219f1577a8826644f12f67d829e818d8ccec92915493
WORKDIR /app
COPY --from=build /app/publish .

EXPOSE 8080
USER 1654:1654
ENTRYPOINT ["dotnet", "WikiFlareResolver.dll"]
