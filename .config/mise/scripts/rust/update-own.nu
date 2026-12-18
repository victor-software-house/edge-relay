#!/usr/bin/env nu

const CRATES_IO_SOURCES = [
    "registry+https://github.com/rust-lang/crates.io-index"
    "sparse+https://index.crates.io/"
]

def read-snapshot [lock_path: string]: nothing -> list<record<name: string, version: string, source: string>> {
    let doc = open --raw $lock_path | from toml
    $doc
    | get --optional package
    | default []
    | each {|pkg|
        {
            name: ($pkg.name | into string)
            version: ($pkg.version | into string)
            source: ($pkg | get --optional source | default "path" | into string)
        }
    }
    | uniq
    | sort-by name version source
}

def main [] {
    let raw_owners = $env.CARGO_TRUSTED_OWNERS? | default "" | str trim
    if ($raw_owners | is-empty) {
        print --stderr "✘ CARGO_TRUSTED_OWNERS is unset or empty: set space-separated crates.io logins"
        exit 1
    }
    let owners = $raw_owners | split row -r '\s+' | where {|s| not ($s | is-empty) }

    let api = "https://crates.io/api/v1"
    let contact = $env.CARGO_UA_CONTACT? | default "https://github.com/victor-software-house"
    let agent = "update-own (" + $contact + ")"

    mut owned_list = []
    for login in $owners {
        let user_res = try {
            http get --headers [User-Agent $agent] $"($api)/users/($login)"
        } catch {
            print --stderr $"✘ looking up crates.io user ($login) failed"
            exit 1
        }
        let user_id = $user_res | get --optional user.id
        if $user_id == null {
            print --stderr $"✘ looking up crates.io user ($login) failed"
            exit 1
        }
        mut page = 1
        loop {
            let current_page = $page
            let url = $"($api)/crates?user_id=($user_id)&per_page=100&page=($current_page)"
            let page_res = try {
                http get --headers [User-Agent $agent] $url
            } catch {
                print --stderr $"✘ listing crates of ($login) failed at page ($current_page)"
                exit 1
            }
            let crates = $page_res | get --optional crates | default []
            for item in $crates {
                $owned_list = ($owned_list | append ($item.name | into string))
            }
            if ($crates | length) < 100 {
                break
            }
            $page += 1
        }
    }
    let owned = $owned_list | uniq | sort

    let manifest = ^cargo locate-project --workspace --message-format plain | str trim
    let lock = $manifest | path dirname | path join "Cargo.lock"
    if not ($lock | path exists) {
        print --stderr $"✘ ($lock) not found"
        exit 1
    }

    let before = read-snapshot $lock
    let specs = (
        $before
        | where {|pkg| ($pkg.source in $CRATES_IO_SOURCES) and ($pkg.name in $owned) }
        | each {|pkg| ["-p" $"($pkg.name)@($pkg.version)"] }
        | flatten
    )

    if ($specs | is-empty) {
        print $"No locked crate is owned by: ($raw_owners)"
        exit 0
    }

    let backup = open --raw $lock
    let spec_labels = $specs | where {|s| $s != "-p" } | str join " "
    print $"Updating past the cooldown: ($spec_labels)"
    try {
        with-env { CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE: "allow" } {
            ^cargo update ...$specs
        }
    } catch {|err|
        $backup | save --force $lock
        print --stderr $"✘ cargo update failed, restored Cargo.lock: ($err.msg)"
        exit 1
    }

    let after = read-snapshot $lock
    let removed = $before | where {|pkg| $pkg not-in $after }
    let added = $after | where {|pkg| $pkg not-in $before }

    let untrusted = $added | where {|pkg| ($pkg.name not-in $owned) or ($pkg.source not-in $CRATES_IO_SOURCES) }
    if not ($untrusted | is-empty) {
        $backup | save --force $lock
        print --stderr "✘ update changed crates outside trusted owners, so Cargo.lock is restored:"
        for pkg in $untrusted {
            print --stderr $"  ($pkg.name) ($pkg.version)"
        }
        exit 1
    }

    if ($added | is-empty) {
        print "No owned crate moved."
        exit 0
    }

    let names = $added | get name | uniq | sort
    print "Updated:"
    for name in $names {
        let old_vers = $removed | where name == $name | get version | str join ","
        let new_vers = $added | where name == $name | get version | str join ","
        let old_label = if ($old_vers | is-empty) { "(new)" } else { $old_vers }
        print $"  ($name) ($old_label) → ($new_vers)"
    }
}
