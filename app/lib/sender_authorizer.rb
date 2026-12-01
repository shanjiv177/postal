# frozen_string_literal: true

# Checks the From (and, if the server allows it, Sender) addresses of an
# outgoing message and picks the domain to authenticate it with. Shared by
# SMTP, the legacy send API and the web UI.
class SenderAuthorizer

  def initialize(server:, credential: nil)
    @server = server
    @credential = credential
  end

  # Every address in From must be on a domain the server can send from. If
  # not, and the server allows it, every address in Sender must be instead.
  #
  # @return [Array(Domain, nil), Array(nil, Symbol)] the domain, or nil and
  #   :unauthenticated_domain
  def authorize(from:, sender:)
    headers = [from]
    headers << sender if @server.allow_sender?

    headers.each do |header|
      addresses = addresses_from(header)
      next if addresses.empty?

      domains = addresses.map { |address| @server.authenticated_domain_for_address(address) }
      next if domains.include?(nil)

      return [domains.first, nil]
    end

    [nil, :unauthenticated_domain]
  end

  # Every address in a header; one value can hold several.
  #
  # Entries without a domain (e.g. "Smith" from "Smith, John <j@x.com>") are
  # skipped. A value that isn't valid RFC 5322 (e.g. "Joe [Work] <j@x.com>")
  # is read leniently if it has one "@", and rejected otherwise since it may
  # hide a second address.
  #
  # @return [Array<String>] empty if there are none or the header is rejected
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

  private

  def addresses_from(header)
    self.class.addresses_in(header)
  end

end
