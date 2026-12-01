# frozen_string_literal: true

# Picks the domain an outgoing message is sent from, using its From header or,
# if the server allows it, its Sender header.
class SenderAuthorizer

  def initialize(server:)
    @server = server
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
