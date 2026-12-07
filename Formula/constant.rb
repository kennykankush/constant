class Constant < Formula
  desc "Local-first subconscious agent cognition kernel for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.15.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/844047103",
          headers: ["Accept: application/octet-stream"]
      sha256 "25d6cf0b79c22939e4dfab24b9e81e9716b51224f155cedb0c4345bb7ed27292"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/844047107",
          headers: ["Accept: application/octet-stream"]
      sha256 "556f2bf0d1e607a67d38a7598182c6861b27bf2938cc2b8120086092f06aed0e"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/844047104",
          headers: ["Accept: application/octet-stream"]
      sha256 "9f6c9278ae8fedcd37713d82801470dd861405a681dce848790b9e66636cb059"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
