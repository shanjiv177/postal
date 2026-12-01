# frozen_string_literal: true

# Checks the From (and, if the server allows it, Sender) addresses of an
# outgoing message and picks the domain to authenticate it with. Shared by
# SMTP, the legacy send API and the web UI.
class SenderAuthorizer

  def initialize(server:, credential: nil)
    @server = server
    @credential = credential
  end

  # Every address in From must be on a domain the server can send from and,
  # if the credential is restricted, on its allowed list. If not, and the
  # server allows it, every address in Sender must be instead.
  #
  # @return [Array(Domain, nil), Array(nil, Symbol)] the domain, or nil and
  #   :unauthenticated_domain or :sender_not_permitted
  def authorize(from:, sender:)
    headers = [from]
    headers << sender if @server.allow_sender?

    sender_not_permitted = false
    headers.each do |header|
      addresses = addresses_from(header)
      next if addresses.empty?

      domains = addresses.map { |address| @server.authenticated_domain_for_address(address) }
      next if domains.include?(nil)

      unless addresses.all? { |address| permitted_by_credential?(address) }
        sender_not_permitted = true
        next
      end

      return [domains.first, nil]
    end

    [nil, sender_not_permitted ? :sender_not_permitted : :unauthenticated_domain]
  end

  # Every address in a header; one value can hold several.
  #
  # Entries without a domain (e.g. "Smith" from "Smith, John <j@x.com>") are
  # skipped, or reject the header if ignore_entries_without_domain is false.
  # A value that isn't valid RFC 5322 (e.g. "Joe [Work] <j@x.com>") is read
  # leniently if it has one "@", and rejected otherwise since it may hide a
  # second address.
  #
  # @return [Array<String>] empty if there are none or the header is rejected
  def self.addresses_in(header, ignore_entries_without_domain: true)
    Array(header).flat_map do |value|
      value = value.to_s.dup.force_encoding(Encoding::UTF_8).scrub
      begin
        addresses = Mail::AddressList.new(value).addresses
        return [] if !ignore_entries_without_domain && addresses.any? { |address| address.domain.blank? }

        addresses.select { |address| address.domain.present? }.map(&:address)
      rescue Mail::Field::ParseError
        return [] unless value.count("@") == 1

        [Postal::Helpers.strip_name_from_address(value)]
      end
    end
  end

  private

  def restricted?
    @credential&.restricted_senders? || false
  end

  # Restricted credentials reject stray entries, so nothing unchecked can be
  # shown next to an allowed address.
  def addresses_from(header)
    self.class.addresses_in(header, ignore_entries_without_domain: !restricted?)
  end

  def permitted_by_credential?(address)
    return true unless restricted?

    @credential.sender_allowed?(address)
  end

end
