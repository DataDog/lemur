'use strict';

angular.module('lemur')

  .controller('RotationGroupCreateController', function ($scope, $uibModalInstance, RotationGroupService, CertificateService, LemurRestangular, toaster) {
    $scope.rotationGroup = LemurRestangular.restangularizeElement(null, {certificates: []}, 'rotation_groups');
    $scope.certificateService = CertificateService;

    $scope.save = function (rotationGroup) {
      RotationGroupService.create(rotationGroup).then(
        function () {
          toaster.pop({
            type: 'success',
            title: rotationGroup.name,
            body: 'Successfully Created!'
          });
          $uibModalInstance.close();
        }, function (response) {
          toaster.pop({
            type: 'error',
            title: rotationGroup.name,
            body: 'lemur-bad-request',
            bodyOutputType: 'directive',
            directiveData: response.data,
            timeout: 100000
          });
        });
    };

    $scope.cancel = function () {
      $uibModalInstance.dismiss('cancel');
    };
  })

  .controller('RotationGroupEditController', function ($scope, $uibModalInstance, RotationGroupService, CertificateService, LemurRestangular, toaster, editId) {
    $scope.certificateService = CertificateService;

    LemurRestangular.one('rotation_groups', editId).get().then(function (rotationGroup) {
      $scope.rotationGroup = rotationGroup;
    });

    $scope.save = function (rotationGroup) {
      RotationGroupService.update(rotationGroup).then(
        function () {
          toaster.pop({
            type: 'success',
            title: rotationGroup.name,
            body: 'Successfully Updated!'
          });
          $uibModalInstance.close();
        }, function (response) {
          toaster.pop({
            type: 'error',
            title: rotationGroup.name,
            body: 'lemur-bad-request',
            bodyOutputType: 'directive',
            directiveData: response.data,
            timeout: 100000
          });
        });
    };

    $scope.cancel = function () {
      $uibModalInstance.dismiss('cancel');
    };
  });
