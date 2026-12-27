class ClipboardGuard < Formula
  desc "Keeps secrets and personal data out of AI coding harnesses"
  homepage "https://github.com/SagarMarthandan/Clipboard-Guard"
  license "MIT"
  head "https://github.com/SagarMarthandan/Clipboard-Guard.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end

  def caveats
    <<~EOS
      Set up your harnesses:            clipboard-guard install
      Run this before `brew uninstall`: clipboard-guard uninstall
    EOS
  end

  test do
    assert_equal "[]", pipe_output("#{bin}/clipboard-guard scan", "hello")
  end
end
