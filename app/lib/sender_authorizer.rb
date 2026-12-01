# frozen_string_literal: true

# Checks the From (and, if the server allows it, Sender) addresses of an
# outgoing message and picks the domain to authenticate it with. Shared by
# SMTP, the legacy send API and the web UI.
class SenderAuthorizer

  def initialize(server:, credential: nil)
    @server = server
    @credential = credential
  end

  # @return [Array(Domain, nil), Array(nil, Symbol)] the domain, or nil and
  #   :unauthenticated_domain
  def authorize(from:, sender:)
    headers = [from]
    headers << sender if @server.allow_sender?

    headers.each do |header|
      values = header.is_a?(Array) ? header : [header.to_s]
      domains = values.map { |value| @server.authenticated_domain_for_address(value) }.compact
      next unless domains.size == values.size

      return domains.first ? [domains.first, nil] : [nil, :unauthenticated_domain]
    end

    [nil, :unauthenticated_domain]
  end

end
