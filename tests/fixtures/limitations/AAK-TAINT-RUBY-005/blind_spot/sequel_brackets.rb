require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    DB["SELECT * FROM users WHERE name = '#{command}'"].all
  end
end
