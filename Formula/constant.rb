class Constant < Formula
  desc "Local-first agent cognition layer for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.12.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/829262196",
          headers: ["Accept: application/octet-stream"]
      sha256 "2e52dc31ee260d5897d9c7583edfd0cd575a74f960ea7f97bb53f5383cd8e5de"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/829262195",
          headers: ["Accept: application/octet-stream"]
      sha256 "a6acfd8dfd8ae82ac0862deeaecf13ac09a529adedf52068a6886b2ec28956fd"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/829262197",
          headers: ["Accept: application/octet-stream"]
      sha256 "4923fe16812d2337d98016d5ddecc957ce02b4133c10225637a124bfa2d10a7d"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
