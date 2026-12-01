# frozen_string_literal: true

# Picks the domain an outgoing message is sent from, using its From header or,
# if the server allows it, its Sender header.
class SenderAuthorizer

  def initialize(server:)
    @server = server
  end

  # Every address in From, or else in Sender, must be on an authenticated domain.
  #
  # @return [Array(Domain, nil), Array(nil, Symbol)] the domain, or nil and
  #   :unauthenticated_domain
  def authorize(from:, sender:)
    headers = [from]
    headers << sender if @server.allow_sender?

    headers.each do |header|
      addresses = self.class.addresses_in(header)
      next if addresses.empty?

      domains = addresses.map { |address| @server.authenticated_domain_for_address(address) }
      next if domains.include?(nil)

      return [domains.first, nil]
    end

    [nil, :unauthenticated_domain]
  end

  # Every address in a header. Entries without a domain, such as "Smith" in
  # "Smith, John <j@x.com>", are skipped. A value that isn't valid RFC 5322 is
  # read leniently if it has one "@", and rejected otherwise as it may hide a
  # second address.
  def self.addresses_in(header)
    Array(header).flat_map do |value|
      value = value.to_s.dup.force_encoding(Encoding::UTF_8).scrub
      begin
        Mail::AddressList.new(value).addresses.select { |address| address.domain.present? }.map(&:address)
      rescue Mail::Field::ParseError
        return [] unless value.count("@") == 1

        [Postal::Helpers.strip_name_from_address(value)]
      end
    end
  end

end
