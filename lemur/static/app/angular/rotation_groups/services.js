'use strict';
angular.module('lemur')
  .service('RotationGroupApi', function (LemurRestangular) {
    LemurRestangular.extendModel('rotation_groups', function (obj) {
      return angular.extend(obj, {
        attachCertificate: function (certificate) {
          this.selectedCertificate = null;
          if (this.certificates === undefined) {
            this.certificates = [];
          }
          var alreadyMember = this.certificates.some(function (member) {
            return member.id === certificate.id;
          });
          if (!alreadyMember) {
            this.certificates.push(certificate);
          }
        },
        removeCertificate: function (index) {
          this.certificates.splice(index, 1);
        }
      });
    });
    return LemurRestangular.all('rotation_groups');
  })

  .service('RotationGroupService', function (RotationGroupApi) {
    var RotationGroupService = this;

    RotationGroupService.create = function (rotationGroup) {
      return RotationGroupApi.post(rotationGroup);
    };

    RotationGroupService.update = function (rotationGroup) {
      return rotationGroup.put();
    };

    return RotationGroupService;
  });
