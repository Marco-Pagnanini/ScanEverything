# Homebrew formula for the terminal mode. It lives in the tap repo Marco-Pagnanini/homebrew-tap
# (Formula/scaneverything.rb); this copy is the source of truth.
# Release: tag vX.Y.Z, push the tag, then set url and sha256 below:
#   curl -sL https://github.com/Marco-Pagnanini/ScanEverything/archive/refs/tags/vX.Y.Z.tar.gz | shasum -a 256
class Scaneverything < Formula
  desc "Runs Java security scanners on a Maven project and writes the course report"
  homepage "https://github.com/Marco-Pagnanini/ScanEverything"
  url "https://github.com/Marco-Pagnanini/ScanEverything/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "e1566e0e9b117738471dd1b7d027bbf75a614ca7a03946f60f3324846102c63a"
  head "https://github.com/Marco-Pagnanini/ScanEverything.git", branch: "feat/terminal-mode"

  depends_on "rust" => :build
  # The scanners themselves (Maven, SpotBugs, CodeQL, ZAP...) are checked at run time, not installed here.

  def install
    system "cargo", "install", "--locked", *std_cargo_args(path: "crates/scaneverything-cli")
  end

  test do
    # Not a terminal: prints the title and exits, no TUI.
    assert_match "Scan Everything", shell_output("#{bin}/scaneverything")
  end
end
