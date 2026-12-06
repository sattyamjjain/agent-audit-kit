require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    Marshal.load(Base64.decode64(command))
  end
end
