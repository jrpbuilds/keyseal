# Pure Go binary built with CGO_ENABLED=0 has no usable debuginfo payload.
%global debug_package %{nil}

Name:           keyseal
Version:        1.2.0
Release:        1%{?dist}
Summary:        CLI that standardizes encrypted file workflows around sops, age, and Git
License:        GPL-3.0-only
URL:            https://www.jrpbuilds.co.uk/projects/keyseal/
BugURL:         https://github.com/jrpbuilds/keyseal/issues
# Both sources are generated locally by packaging/rpm/update-vendor.sh
# (deliberately not GitHub auto-archives: those are non-deterministic).
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.gz
BuildRequires:  golang >= 1.27
BuildRequires:  git-core

%description
Keyseal is a small CLI that standardizes encrypted file workflows around
sops, age, and Git. It was built to solve a real production problem:
managing Git-backed SOPS secret workflows at scale.

%prep
%autosetup -n %{name}-%{version}
tar -xzf %{SOURCE1}

%build
export GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off CGO_ENABLED=0
go build -trimpath -ldflags "-X github.com/jrpbuilds/keyseal/internal/buildinfo.Version=v%{version} \
  -X github.com/jrpbuilds/keyseal/internal/buildinfo.Commit=%{?commit} \
  -X github.com/jrpbuilds/keyseal/internal/buildinfo.Date=%{?date}" \
  -o keyseal ./cmd/keyseal

%check
export GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off
go test ./...

%install
install -D -m 0755 keyseal %{buildroot}%{_bindir}/keyseal

%files
%license LICENSE
%doc README.md
%{_bindir}/keyseal

%changelog
* Wed Dec 02 2026 jrp <jrp.public@proton.me> - 1.2.0-1
- Initial COPR package
